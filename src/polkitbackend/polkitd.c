/*
 * Copyright (C) 2008-2010 Red Hat, Inc.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General
 * Public License along with this library; if not, write to the
 * Free Software Foundation, Inc., 59 Temple Place, Suite 330,
 * Boston, MA 02111-1307, USA.
 *
 * Author: David Zeuthen <davidz@redhat.com>
 */

#include <signal.h>
#include <errno.h>
#include <libintl.h>
#include <stdlib.h>

#include <glib-unix.h>

#include <pwd.h>
#include <grp.h>

#include <polkit/polkit.h>
#include <polkitbackend/polkitbackend.h>

#ifdef HAVE_LIBSYSTEMD
#  include <systemd/sd-daemon.h>
#endif

/* ---------------------------------------------------------------------------------------------------- */

static PolkitBackendAuthority *authority = NULL;
static gpointer                registration_id = NULL;
static GMainLoop              *loop = NULL;
static gint                    exit_status = EXIT_FAILURE;
static gboolean                opt_replace = FALSE;
static gboolean                opt_no_debug = FALSE;
static gchar                  *opt_log_level = "notice";
static GOptionEntry            opt_entries[] = {
  {"replace", 'r', 0, G_OPTION_ARG_NONE, &opt_replace, "Replace existing daemon", NULL},
  {"no-debug", 'n', 0, G_OPTION_ARG_NONE, &opt_no_debug, "Don't print debug information to stderr and stdout", NULL},
  {"log-level", 'l', 0, G_OPTION_ARG_STRING, &opt_log_level, "Set a level of logging (syslog style). Defaults to 'notice'.",
          "[emerg|alert|crit|err|warning|notice|info|debug]"},
  {NULL }
};

static gboolean
load_key_from_config_file (const gchar *filename,
                           const gchar *section,
                           const gchar *key,
                           gchar **ret_value)
{
  gboolean r;
  gchar *value = NULL;
  GError *error = NULL;
  GKeyFile *config_file = NULL;

  g_assert (ret_value != NULL);

  config_file = g_key_file_new ();
  g_assert (config_file != NULL);

  r = g_key_file_load_from_file (config_file, filename, 0, &error);
  if (!r)
    {
      if (!g_error_matches (error, G_FILE_ERROR, G_FILE_ERROR_NOENT))
        g_printerr ("Error loading config file '%s': %s\n", filename, error->message);
      goto out;
    }

  value = g_key_file_get_string (config_file, section, key, &error);
  if (value == NULL)
    {
      r = FALSE;
      if (!g_error_matches (error, G_KEY_FILE_ERROR, G_KEY_FILE_ERROR_KEY_NOT_FOUND))
        g_printerr ("Error reading '%s' from config file '%s': %s\n", key, filename, error->message);
      goto out;
    }

  *ret_value = value;
  value = NULL;
  r = TRUE;

out:
  if (error)
    g_error_free (error);
  g_key_file_free (config_file);
  g_free (value);

  return r;
}

static gboolean
parse_expiration_seconds (guint *ret_expiration_seconds)
{
  gboolean r;
  gchar *value = NULL;
  gchar *end_ptr = NULL;
  guint64 expiration_seconds;

  g_assert (ret_expiration_seconds != NULL);

  r = load_key_from_config_file ("/etc/polkit-1/polkitd.conf",
                                 "Polkitd",
                                 "ExpirationSeconds",
                                 &value);
  if (!r)
    r = load_key_from_config_file ("/run/polkit-1/polkitd.conf",
                                   "Polkitd",
                                   "ExpirationSeconds",
                                   &value);
  if (!r)
    r = load_key_from_config_file ("/usr/share/polkit-1/polkitd.conf",
                                   "Polkitd",
                                   "ExpirationSeconds",
                                   &value);
  if (!r)
    goto out;

  expiration_seconds = g_ascii_strtoull (value, &end_ptr, 10);
  if ((expiration_seconds == G_MAXUINT64 && errno == ERANGE) ||
      (expiration_seconds == 0 && end_ptr == value) ||
      (expiration_seconds == 0 && errno == EINVAL) ||
      expiration_seconds > G_MAXUINT ||
      *end_ptr != '\0')
    {
      g_printerr ("Error parsing ExpirationSeconds value '%s' from config file\n", value);
      r = FALSE;
      goto out;
    }

  *ret_expiration_seconds = (guint) expiration_seconds;
  r = TRUE;

out:
  g_free (value);

  return r;
}

static void
on_bus_acquired (GDBusConnection *connection,
                 const gchar     *name,
                 gpointer         user_data)
{
  GError *error;

  g_print ("Connected to the system bus\n");

  g_assert (registration_id == NULL);

  error = NULL;
  registration_id = polkit_backend_authority_register (authority,
                                                       connection,
                                                       "/org/freedesktop/PolicyKit1/Authority",
                                                       &error);
  if (registration_id == NULL)
    {
      g_printerr ("Error registering authority: %s\n", error->message);
      g_error_free (error);
      g_main_loop_quit (loop); /* exit */
    }
}

static void
on_name_lost (GDBusConnection *connection,
              const gchar     *name,
              gpointer         user_data)
{
  polkit_backend_authority_log (POLKIT_BACKEND_AUTHORITY (authority),
                                LOG_LEVEL_WARNING,
                                "Lost the name org.freedesktop.PolicyKit1 - exiting");
  g_main_loop_quit (loop);
}

static void
on_name_acquired (GDBusConnection *connection,
                  const gchar     *name,
                  gpointer         user_data)
{
  exit_status = EXIT_SUCCESS;

  polkit_backend_authority_log (POLKIT_BACKEND_AUTHORITY (authority),
                                LOG_LEVEL_INFO,
                                "Acquired the name org.freedesktop.PolicyKit1 on the system bus");

#ifdef HAVE_LIBSYSTEMD
  sd_notify (0, "READY=1\nSTATUS=Processing requests...");
#endif
}

static gboolean
on_sigint_sigterm (gpointer user_data)
{
  g_print ("Handling %s\n", (const char *) user_data);
  g_main_loop_quit (loop);
  return TRUE;
}

#ifdef HAVE_LIBSYSTEMD
static gboolean
on_watchdog_timeout (gpointer user_data)
{
  sd_notify (0, "WATCHDOG=1");
  return G_SOURCE_CONTINUE;
}
#endif

static gboolean
on_sighup (gpointer user_data)
{
  guint expiration_seconds;

#ifdef HAVE_LIBSYSTEMD
  gchar reload_message[sizeof("RELOADING=1\nMONOTONIC_USEC=18446744073709551615")];
  gint64 monotonic_now;

  /* Notify systemd that we are reloading, including a CLOCK_MONOTONIC timestamp in usec
   * so that the program is compatible with a Type=notify-reload service. */

  monotonic_now = g_get_monotonic_time ();
  g_snprintf (reload_message, sizeof(reload_message), "RELOADING=1\nMONOTONIC_USEC=%" G_GINT64_FORMAT, monotonic_now);

  sd_notify (0, reload_message);
#endif

  g_print ("Handling SIGHUP\n");

  polkit_backend_interactive_authority_reload (POLKIT_BACKEND_INTERACTIVE_AUTHORITY (authority));

  if (parse_expiration_seconds (&expiration_seconds))
    polkit_backend_interactive_authority_set_expiration_seconds (POLKIT_BACKEND_INTERACTIVE_AUTHORITY (authority),
                                                                 expiration_seconds);

#ifdef HAVE_LIBSYSTEMD
  /* Notify systemd that we have finished reloading. */
  sd_notify (0, "READY=1\nSTATUS=Processing requests...");
#endif

  return TRUE;
}

static gboolean
become_user (const gchar  *user,
             GError      **error)
{
  gboolean ret = FALSE;
  struct passwd *pw;

  g_return_val_if_fail (user != NULL, FALSE);
  g_return_val_if_fail (error == NULL || *error == NULL, FALSE);

  pw = getpwnam (user);
  if (pw == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "Error calling getpwnam(): %s", g_strerror(errno));
      goto out;
    }

  if ((geteuid () == pw->pw_uid) && (getuid () == pw->pw_uid) &&
      (getegid () == pw->pw_gid) && (getgid () == pw->pw_gid))
    {
      /* already running as user */
      ret = TRUE;
      goto out;
    }

  if (setgroups (0, NULL) != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "Error clearing groups: %s", g_strerror(errno));
      goto out;
    }
  if (initgroups (pw->pw_name, pw->pw_gid) != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "Error initializing groups: %s", g_strerror(errno));
      goto out;
    }

  (void) setregid (pw->pw_gid, pw->pw_gid);
  (void) setreuid (pw->pw_uid, pw->pw_uid);
  if ((geteuid () != pw->pw_uid) || (getuid () != pw->pw_uid) ||
      (getegid () != pw->pw_gid) || (getgid () != pw->pw_gid))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "Error becoming real+effective uid %d and gid %d: %s",
                   (int) pw->pw_uid, (int) pw->pw_gid, g_strerror(errno));
      goto out;
    }

  if (chdir ("/") != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "Error changing to root directory %s: %s",
                   pw->pw_dir, g_strerror(errno));
      goto out;
    }


  ret = TRUE;
  g_print ("Successfully changed to user %s\n", user);

 out:
  return ret;
}

int
main (int    argc,
      char **argv)
{
  GError *error;
  GOptionContext *opt_context;
  guint name_owner_id;
  guint sigint_id;
  guint sigterm_id;
  guint sighup_id;
  guint expiration_seconds;
  guint watchdog_id;
#ifdef HAVE_LIBSYSTEMD
  uint64_t watchdog_usec;
#endif

  loop = NULL;
  opt_context = NULL;
  name_owner_id = 0;
  sigint_id = 0;
  sigterm_id = 0;
  sighup_id = 0;
  registration_id = NULL;
  watchdog_id = 0;

  /* Disable remote file access from GIO. */
  setenv ("GIO_USE_VFS", "local", 1);

  /* Messages such as pkexec's are translated here, for the agent that shows them. */
  bindtextdomain (GETTEXT_PACKAGE, PACKAGE_LOCALE_DIR);
  bind_textdomain_codeset (GETTEXT_PACKAGE, "UTF-8");

  opt_context = g_option_context_new ("polkit system daemon");
  g_option_context_add_main_entries (opt_context, opt_entries, NULL);
  error = NULL;
  if (!g_option_context_parse (opt_context, &argc, &argv, &error))
    {
      g_printerr ("Error parsing options: %s\n", error->message);
      g_error_free (error);
      goto out;
    }

  /* If --no-debug is requested don't clutter stdout/stderr etc.
   */
  if (opt_no_debug)
    {
      gint dev_null_fd;
      dev_null_fd = open ("/dev/null", O_RDWR);
      if (dev_null_fd >= 0)
        {
          dup2 (dev_null_fd, STDIN_FILENO);
          dup2 (dev_null_fd, STDOUT_FILENO);
          dup2 (dev_null_fd, STDERR_FILENO);
          close (dev_null_fd);
        }
      else
        {
          g_warning ("Error opening /dev/null: %s", g_strerror(errno));
        }
    }

  error = NULL;
  if (!become_user (POLKITD_USER, &error))
    {
      g_printerr ("Error switching to user %s: %s\n",
                  POLKITD_USER, error->message);
      g_clear_error (&error);
      goto out;
    }

  if (g_getenv ("PATH") == NULL)
    g_setenv ("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", TRUE);

  polkit_backend_authority_set_log_level (opt_log_level);

  authority = polkit_backend_authority_get ();

  loop = g_main_loop_new (NULL, FALSE);

  sigint_id = g_unix_signal_add (SIGINT,
                                 on_sigint_sigterm,
                                 "SIGINT");

  sigterm_id = g_unix_signal_add (SIGTERM,
                                  on_sigint_sigterm,
                                  "SIGTERM");

  sighup_id = g_unix_signal_add (SIGHUP,
                                 on_sighup,
                                 NULL);

  name_owner_id = g_bus_own_name (G_BUS_TYPE_SYSTEM,
                                  "org.freedesktop.PolicyKit1",
                                  G_BUS_NAME_OWNER_FLAGS_ALLOW_REPLACEMENT |
                                    (opt_replace ? G_BUS_NAME_OWNER_FLAGS_REPLACE : 0),
                                  on_bus_acquired,
                                  on_name_acquired,
                                  on_name_lost,
                                  NULL,
                                  NULL);

  if (parse_expiration_seconds (&expiration_seconds))
    polkit_backend_interactive_authority_set_expiration_seconds (POLKIT_BACKEND_INTERACTIVE_AUTHORITY (authority),
                                                                 expiration_seconds);

#ifdef HAVE_LIBSYSTEMD
  if (sd_watchdog_enabled (0, &watchdog_usec) > 0)
    {
      guint watchdog_interval_msec = (guint) MAX (MIN (watchdog_usec / 2 / 1000, G_MAXUINT), 1);
      /* Failure to ping means service termination, so set high priority for the event */
      watchdog_id = g_timeout_add_full (G_PRIORITY_HIGH,
                                        watchdog_interval_msec,
                                        on_watchdog_timeout,
                                        NULL,
                                        NULL);

      g_print ("Enabled watchdog ping every %u msec\n", watchdog_interval_msec);
    }
#endif

  g_print ("Entering main event loop\n");

  g_main_loop_run (loop);

#ifdef HAVE_LIBSYSTEMD
  sd_notify (0, "STOPPING=1");
#endif

  g_print ("Shutting down\n");
 out:
  if (sigint_id > 0)
    g_source_remove (sigint_id);
  if (sigterm_id > 0)
    g_source_remove (sigterm_id);
  if (sighup_id > 0)
    g_source_remove (sighup_id);
  if (watchdog_id > 0)
    g_source_remove (watchdog_id);
  if (name_owner_id != 0)
    g_bus_unown_name (name_owner_id);
  if (registration_id != NULL)
    polkit_backend_authority_unregister (registration_id);
  if (authority != NULL)
    g_object_unref (authority);
  if (loop != NULL)
    g_main_loop_unref (loop);
  if (opt_context != NULL)
    g_option_context_free (opt_context);

  g_print ("Exiting with code %d\n", exit_status);
  return exit_status;
}
