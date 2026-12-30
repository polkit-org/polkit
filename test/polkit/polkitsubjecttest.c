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

#include "glib.h"
#include <polkit/polkit.h>
#include <polkit/polkitprivate.h>

/* The pid is out of the range of the kernel, so there is no such process */
#define PROCESS "'pid': <uint32 2000000000>, 'start-time': <uint64 1>"

static void
test_unix_process (gconstpointer user_data)
{
  const gchar *uid = user_data;
  gchar *str;
  GVariant *value;
  PolkitSubject *subject;
  GError *error = NULL;

  str = g_strdup_printf ("('unix-process', {" PROCESS ", 'uid': <%s>})", uid);
  value = g_variant_new_parsed (str);
  g_variant_ref_sink (value);
  g_free (str);

  subject = polkit_subject_new_for_gvariant (value, &error);
  g_assert_no_error (error);
  g_assert (POLKIT_IS_UNIX_PROCESS (subject));
  g_assert_cmpint (polkit_unix_process_get_pid (POLKIT_UNIX_PROCESS (subject)), ==, 2000000000);
  g_assert_cmpuint (polkit_unix_process_get_start_time (POLKIT_UNIX_PROCESS (subject)), ==, 1);
  g_assert_cmpuint ((guint32) polkit_unix_process_get_uid (POLKIT_UNIX_PROCESS (subject)), ==, 4000000000);

  g_object_unref (subject);
  g_variant_unref (value);
}

static void
test_unix_process_without_uid (void)
{
  GVariant *value;
  PolkitSubject *subject;
  GError *error = NULL;

  value = g_variant_new_parsed ("('unix-process', {" PROCESS "})");
  g_variant_ref_sink (value);

  subject = polkit_subject_new_for_gvariant (value, &error);
  g_assert_no_error (error);
  g_assert (POLKIT_IS_UNIX_PROCESS (subject));
  g_assert_cmpint (polkit_unix_process_get_uid (POLKIT_UNIX_PROCESS (subject)), ==, -1);

  g_object_unref (subject);
  g_variant_unref (value);
}

static void
test_wrong_type (gconstpointer user_data)
{
  GVariant *value;
  PolkitSubject *subject;
  GError *error = NULL;

  value = g_variant_new_parsed (user_data);
  g_variant_ref_sink (value);

  subject = polkit_subject_new_for_gvariant (value, &error);
  g_assert_error (error, POLKIT_ERROR, POLKIT_ERROR_FAILED);
  g_assert (g_strstr_len (error->message, -1, "found but is of type") != NULL);
  g_assert (subject == NULL);

  g_error_free (error);
  g_variant_unref (value);
}

int
main (int argc, char *argv[])
{
  g_test_init (&argc, &argv, NULL);

  g_test_add_data_func ("/PolkitSubject/unix_process/uid_int32",
                        "int32 -294967296", test_unix_process);
  g_test_add_data_func ("/PolkitSubject/unix_process/uid_uint32",
                        "uint32 4000000000", test_unix_process);
  g_test_add_func ("/PolkitSubject/unix_process/no_uid",
                   test_unix_process_without_uid);

  g_test_add_data_func ("/PolkitSubject/unix_process/uid_wrong_type",
                        "('unix-process', {" PROCESS ", 'uid': <int64 500>})", test_wrong_type);
  g_test_add_data_func ("/PolkitSubject/unix_process/pidfd_wrong_type",
                        "('unix-process', {" PROCESS ", 'uid': <500>, 'pidfd': <3>})", test_wrong_type);
  g_test_add_data_func ("/PolkitSubject/unix_process/pid_wrong_type",
                        "('unix-process', {'pid': <1>, 'start-time': <uint64 1>, 'uid': <500>})", test_wrong_type);
  g_test_add_data_func ("/PolkitSubject/unix_process/start_time_wrong_type",
                        "('unix-process', {'pid': <uint32 1>, 'start-time': <1>, 'uid': <500>})", test_wrong_type);
  g_test_add_data_func ("/PolkitSubject/unix_session/session_id_wrong_type",
                        "('unix-session', {'session-id': <1>})", test_wrong_type);
  g_test_add_data_func ("/PolkitSubject/system_bus_name/name_wrong_type",
                        "('system-bus-name', {'name': <1>})", test_wrong_type);

  return g_test_run ();
}
