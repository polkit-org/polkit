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

#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "glib.h"
#include <polkit/polkit.h>

static pid_t
start_child (void)
{
  pid_t pid;

  pid = fork ();
  g_assert_cmpint (pid, >=, 0);
  if (pid == 0)
    {
      /* Don't stay behind if the test fails */
      alarm (10);
      pause ();
      _exit (0);
    }
  return pid;
}

static void
stop_child (pid_t pid)
{
  g_assert_cmpint (kill (pid, SIGKILL), ==, 0);
  g_assert_cmpint (waitpid (pid, NULL, 0), ==, pid);
}

static void
test_set_pid (void)
{
  PolkitUnixProcess *process;
  gboolean has_pidfd;
  pid_t child;

  child = start_child ();

  process = POLKIT_UNIX_PROCESS (polkit_unix_process_new_for_owner (getpid (), 0, -1));
  has_pidfd = polkit_unix_process_get_pidfd (process) >= 0;
  g_assert_cmpint (polkit_unix_process_get_pid (process), ==, getpid ());

  polkit_unix_process_set_pid (process, child);
  g_assert_cmpint (polkit_unix_process_get_pid (process), ==, child);
  g_assert_cmpint (polkit_unix_process_get_pidfd (process) >= 0, ==, has_pidfd);
  g_assert_false (polkit_unix_process_get_pidfd_is_safe (process));
  if (has_pidfd)
    g_assert_cmpint (polkit_unix_process_get_ppid (process), ==, getpid ());

  stop_child (child);

  /* A process with a pidfd is no longer found by its pid after it has exited */
  if (has_pidfd)
    g_assert_cmpint (polkit_unix_process_get_pid (process), ==, 0);

  g_object_unref (process);
}

static void
test_set_pid_after_exit (void)
{
  PolkitUnixProcess *process;
  gboolean has_pidfd;
  pid_t old, new;

  process = POLKIT_UNIX_PROCESS (polkit_unix_process_new_for_owner (getpid (), 0, -1));
  has_pidfd = polkit_unix_process_get_pidfd (process) >= 0;
  g_object_unref (process);

  /* There is no process with this pid, so the object stores the pid */
  old = start_child ();
  stop_child (old);
  process = POLKIT_UNIX_PROCESS (polkit_unix_process_new_for_owner (old, 0, -1));
  g_assert_cmpint (polkit_unix_process_get_pidfd (process), ==, -1);

  new = start_child ();
  polkit_unix_process_set_pid (process, new);
  g_assert_cmpint (polkit_unix_process_get_pid (process), ==, new);
  g_assert_cmpint (polkit_unix_process_get_pidfd (process) >= 0, ==, has_pidfd);

  stop_child (new);
  g_object_unref (process);
}

int
main (int argc, char *argv[])
{
  g_test_init (&argc, &argv, NULL);

  g_test_add_func ("/PolkitUnixProcess/set_pid", test_set_pid);
  g_test_add_func ("/PolkitUnixProcess/set_pid_after_exit", test_set_pid_after_exit);

  return g_test_run ();
}
