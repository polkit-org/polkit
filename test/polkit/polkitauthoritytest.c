/*
 * Copyright (C) 2026 Ievgen Bondarenko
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
 */

#include <gio/gio.h>
#include <polkit/polkit.h>

#define AUTHORITY_NAME      "org.freedesktop.PolicyKit1"
#define AUTHORITY_PATH      "/org/freedesktop/PolicyKit1/Authority"
#define AUTHORITY_INTERFACE "org.freedesktop.PolicyKit1.Authority"

#define TEST_SECONDS 3

/* The test plays polkitd. The objects of the library are created and finalized in worker threads,
 * while the main thread handles the signals of the authority.
 */

static const gchar introspection_xml[] =
  "<node>"
  "  <interface name='" AUTHORITY_INTERFACE "'>"
  "    <method name='CheckAuthorization'>"
  "      <arg type='(sa{sv})' direction='in'/>"
  "      <arg type='s' direction='in'/>"
  "      <arg type='a{ss}' direction='in'/>"
  "      <arg type='u' direction='in'/>"
  "      <arg type='s' direction='in'/>"
  "      <arg type='(bba{ss})' direction='out'/>"
  "    </method>"
  "    <signal name='Changed'/>"
  "  </interface>"
  "</node>";

/* The connection of the test in its role as polkitd */
static GDBusConnection *authority_connection;
static gint done;
static gint running;

static GDBusConnection *
connect_to_system_bus (void)
{
  GDBusConnection *connection;
  GError *error = NULL;
  gchar *address;

  address = g_dbus_address_get_for_bus_sync (G_BUS_TYPE_SYSTEM, NULL, &error);
  g_assert_no_error (error);
  connection = g_dbus_connection_new_for_address_sync (address,
                                                       G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
                                                       G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
                                                       NULL,
                                                       NULL,
                                                       &error);
  g_assert_no_error (error);
  g_free (address);
  return connection;
}

static void
handle_method_call (GDBusConnection       *connection,
                    const gchar           *sender,
                    const gchar           *object_path,
                    const gchar           *interface_name,
                    const gchar           *method_name,
                    GVariant              *parameters,
                    GDBusMethodInvocation *invocation,
                    gpointer               user_data)
{
  g_dbus_method_invocation_return_value (invocation, g_variant_new ("((bba{ss}))", TRUE, FALSE, NULL));
}

static const GDBusInterfaceVTable vtable = { handle_method_call, NULL, NULL };

static GDBusConnection *
start_authority (GMainContext *context)
{
  GDBusConnection *connection;
  GDBusNodeInfo *info;
  GError *error = NULL;
  GVariant *result;

  g_main_context_push_thread_default (context);

  connection = connect_to_system_bus ();
  info = g_dbus_node_info_new_for_xml (introspection_xml, &error);
  g_assert_no_error (error);
  g_dbus_connection_register_object (connection,
                                     AUTHORITY_PATH,
                                     info->interfaces[0],
                                     &vtable,
                                     NULL,
                                     NULL,
                                     &error);
  g_assert_no_error (error);
  g_dbus_node_info_unref (info);
  result = g_dbus_connection_call_sync (connection,
                                        "org.freedesktop.DBus",
                                        "/org/freedesktop/DBus",
                                        "org.freedesktop.DBus",
                                        "RequestName",
                                        g_variant_new ("(su)", AUTHORITY_NAME, 0),
                                        G_VARIANT_TYPE ("(u)"),
                                        G_DBUS_CALL_FLAGS_NONE,
                                        -1,
                                        NULL,
                                        &error);
  g_assert_no_error (error);
  g_variant_unref (result);

  g_main_context_pop_thread_default (context);
  return connection;
}

static gpointer
run_authority (gpointer user_data)
{
  g_main_loop_run (user_data);
  return NULL;
}

/* Emits a signal, and waits up to 0.5 ms, so that the main thread handles it at about the time
 * when the caller drops the last reference.
 */
static void
emit_changed_and_wait (void)
{
  GError *error = NULL;

  g_dbus_connection_emit_signal (authority_connection,
                                 NULL,
                                 AUTHORITY_PATH,
                                 AUTHORITY_INTERFACE,
                                 "Changed",
                                 NULL,
                                 &error);
  g_assert_no_error (error);
  g_dbus_connection_flush_sync (authority_connection, NULL, &error);
  g_assert_no_error (error);
  g_usleep (g_random_int_range (0, 500));
}

static void
thread_finished (void)
{
  g_atomic_int_add (&running, -1);
  g_main_context_wakeup (NULL);
}

static gpointer
churn_authority (gpointer user_data)
{
  while (!g_atomic_int_get (&done))
    {
      GError *error = NULL;
      PolkitAuthority *authority = polkit_authority_get_sync (NULL, &error);

      g_assert_no_error (error);
      g_assert (POLKIT_IS_AUTHORITY (authority));
      emit_changed_and_wait ();
      g_object_unref (authority);
    }
  thread_finished ();
  return NULL;
}

static gpointer
churn_permission (gpointer user_data)
{
  while (!g_atomic_int_get (&done))
    {
      GError *error = NULL;
      GPermission *permission = polkit_permission_new_sync ("com.example.test", NULL, NULL, &error);
      GObject *pending;
      GWeakRef weak_ref;

      g_assert_no_error (error);
      g_assert_true (g_permission_get_allowed (permission));
      g_weak_ref_init (&weak_ref, permission);
      emit_changed_and_wait ();
      g_object_unref (permission);

      /* The signal can make the permission ask the authority again. Wait for the end of this. */
      while ((pending = g_weak_ref_get (&weak_ref)) != NULL)
        {
          g_object_unref (pending);
          g_usleep (100);
        }
      g_weak_ref_clear (&weak_ref);
    }
  thread_finished ();
  return NULL;
}

static gboolean
stop_threads (gpointer user_data)
{
  g_atomic_int_set (&done, 1);
  return G_SOURCE_REMOVE;
}

static void
run_in_threads (GThreadFunc func)
{
  GThread *threads[2];
  guint n;

  g_atomic_int_set (&done, 0);
  g_atomic_int_set (&running, G_N_ELEMENTS (threads));
  for (n = 0; n < G_N_ELEMENTS (threads); n++)
    threads[n] = g_thread_new ("churn", func, NULL);

  g_timeout_add_seconds (TEST_SECONDS, stop_threads, NULL);
  while (g_atomic_int_get (&running) > 0)
    g_main_context_iteration (NULL, TRUE);

  for (n = 0; n < G_N_ELEMENTS (threads); n++)
    g_thread_join (threads[n]);
}

static void
test_authority (void)
{
  run_in_threads (churn_authority);
}

static void
test_permission (void)
{
  run_in_threads (churn_permission);
}

int
main (int argc, char *argv[])
{
  GDBusConnection *system_bus;
  GError *error = NULL;
  GMainContext *context;
  GMainLoop *loop;
  GThread *thread;
  gint ret;

  g_test_init (&argc, &argv, NULL);

  context = g_main_context_new ();
  loop = g_main_loop_new (context, FALSE);
  authority_connection = start_authority (context);
  thread = g_thread_new ("authority", run_authority, loop);

  /* The library uses this connection, so it doesn't need a new one for each authority */
  system_bus = g_bus_get_sync (G_BUS_TYPE_SYSTEM, NULL, &error);
  g_assert_no_error (error);

  g_test_add_func ("/PolkitAuthority/finalize_in_thread", test_authority);
  g_test_add_func ("/PolkitPermission/finalize_in_thread", test_permission);
  ret = g_test_run ();

  g_main_loop_quit (loop);
  g_thread_join (thread);
  g_object_unref (system_bus);
  g_object_unref (authority_connection);
  g_main_loop_unref (loop);
  g_main_context_unref (context);
  return ret;
}
