#!/usr/bin/python3
# An authentication agent that returns from BeginAuthentication late
#
# It runs polkit-agent-helper-1 (setuid mode) like a real agent: sends the cookie,
# answers the password prompt, and reads SUCCESS. At that point polkitd has
# accepted the response. Instead of returning right away it creates <done-file>
# and waits for <go-file>, so the caller can remove the user from the admin group
# in the window between "response accepted" and "agent returned". Only the check
# right before the grant (in authentication_agent_begin_cb()) can catch that.
#
# Usage (as the user): late-agent.py <password> <subject-pid> <done-file> <go-file>
import os
import pwd
import subprocess
import sys

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

HELPER = "/usr/lib/polkit-1/polkit-agent-helper-1"
IFACE = "org.freedesktop.PolicyKit1.AuthenticationAgent"
password, subject_pid, done_file, go_file = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
user = pwd.getpwuid(os.getuid()).pw_name


class Agent(dbus.service.Object):
    @dbus.service.method(IFACE, in_signature="sssa{ss}sa(sa{sv})", out_signature="",
                         async_callbacks=("reply", "error"))
    def BeginAuthentication(self, action_id, message, icon, details, cookie, identities, reply, error):
        h = subprocess.Popen([HELPER, user], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        h.stdin.write(cookie + "\n"); h.stdin.flush()
        result = "FAILURE"
        for line in h.stdout:
            if line.startswith("PAM_PROMPT_ECHO"):
                h.stdin.write(password + "\n"); h.stdin.flush()
            elif line.startswith(("SUCCESS", "FAILURE")):
                result = line.strip()
                break
        h.stdin.close(); h.wait()
        print("AGENT: helper said " + result, flush=True)
        open(done_file, "w").close()

        def wait_go():
            if not os.path.exists(go_file):
                return True
            print("AGENT: returning from BeginAuthentication", flush=True)
            reply()
            GLib.timeout_add(500, loop.quit)
            return False
        GLib.timeout_add(100, wait_go)

    @dbus.service.method(IFACE, in_signature="s", out_signature="")
    def CancelAuthentication(self, cookie):
        print("AGENT: cancelled", flush=True)


dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SystemBus()
agent = Agent(bus, "/org/freedesktop/PolicyKit1/TestLateAgent")
authority = dbus.Interface(bus.get_object("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority"),
                           "org.freedesktop.PolicyKit1.Authority")
subject = ("unix-process", {"pid": dbus.UInt32(subject_pid), "start-time": dbus.UInt64(0)})
authority.RegisterAuthenticationAgent(subject, "C", "/org/freedesktop/PolicyKit1/TestLateAgent")
print("AGENT: registered for pid %d" % subject_pid, flush=True)
loop = GLib.MainLoop()
GLib.timeout_add(60000, loop.quit)
loop.run()
