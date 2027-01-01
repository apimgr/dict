//go:build !windows

package svcmgr

import (
	"encoding/xml"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
)

type servicePaths struct {
	config string
	data   string
	cache  string
	logs   string
	run    string
	backup string
}

type serviceFile struct {
	path       string
	contents   string
	executable bool
}

func pathsForSystemService(manager Manager, organization, service string) (servicePaths, error) {
	if !validServiceName(organization) || !validServiceName(service) {
		return servicePaths{}, fmt.Errorf("invalid service path identity")
	}
	switch runtime.GOOS {
	case "linux":
		return servicePaths{
			config: "/etc/" + organization + "/" + service,
			data:   "/var/lib/" + organization + "/" + service,
			cache:  "/var/cache/" + organization + "/" + service,
			logs:   "/var/log/" + organization + "/" + service,
			run:    "/var/run/" + organization + "/" + service,
			backup: "/mnt/Backups/" + organization + "/" + service,
		}, nil
	case "darwin":
		root := "/Library/Application Support/" + organization + "/" + service
		return servicePaths{
			config: root,
			data:   filepath.Join(root, "data"),
			cache:  "/Library/Caches/" + organization + "/" + service,
			logs:   "/Library/Logs/" + organization + "/" + service,
			run:    "/var/run/" + organization + "/" + service,
			backup: "/Library/Backups/" + organization + "/" + service,
		}, nil
	case "freebsd", "openbsd", "netbsd":
		return servicePaths{
			config: "/usr/local/etc/" + organization + "/" + service,
			data:   "/var/db/" + organization + "/" + service,
			cache:  "/var/cache/" + organization + "/" + service,
			logs:   "/var/log/" + organization + "/" + service,
			run:    "/var/run/" + organization + "/" + service,
			backup: "/var/backups/" + organization + "/" + service,
		}, nil
	default:
		return servicePaths{}, fmt.Errorf("service paths are unsupported on %s", runtime.GOOS)
	}
}

func systemServiceFiles(manager Manager, organization, service, executable string) ([]serviceFile, error) {
	paths, err := pathsForSystemService(manager, organization, service)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(executable) == "" || !filepath.IsAbs(executable) {
		return nil, fmt.Errorf("service executable must be an absolute path")
	}
	serviceID := organization + "." + service
	plistName := "io.github." + serviceID
	quotedExecutable := quoteOpenRC(executable)
	pidFile := "/var/run/" + organization + "-" + service + ".pid"

	switch manager {
	case Systemd:
		contents := fmt.Sprintf("[Unit]\nDescription=%s service\nDocumentation=https://github.com/apimgr/dict/tree/main/docs\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=%s\nRestart=on-failure\nRestartSec=5\nStandardOutput=journal\nStandardError=journal\nEnvironment=\"HOME=%s\"\nProtectSystem=true\nProtectHome=yes\nPrivateTmp=yes\nExecStartPre=+/usr/bin/install -d -m 0755 %s %s %s %s %s\nReadWritePaths=-%s\nReadWritePaths=-%s\nReadWritePaths=-%s\nReadWritePaths=-%s\nReadWritePaths=-%s\nReadWritePaths=-%s\nReadWritePaths=-/usr/local/bin\n\n[Install]\nWantedBy=multi-user.target\n",
			service, quoteSystemd(executable), systemdEscape(paths.data), systemdEscape(paths.config), systemdEscape(paths.data), systemdEscape(paths.cache), systemdEscape(paths.logs), systemdEscape(paths.run), systemdEscape(paths.config), systemdEscape(paths.data), systemdEscape(paths.cache), systemdEscape(paths.logs), systemdEscape(paths.run), systemdEscape(paths.backup))
		return []serviceFile{{path: "/etc/systemd/system/" + service + ".service", contents: contents}}, nil
	case OpenRC:
		contents := fmt.Sprintf("#!/sbin/openrc-run\nname=%s\ndescription=%s\ncommand=%s\ncommand_args=\nexport HOME=%s\npidfile=%s\ncommand_background=true\noutput_log=%s\nerror_log=%s\n\ndepend() {\n  need net\n  after firewall\n  use dns logger\n}\n\nstart_pre() {\n  checkpath -d -m 0755 /var/run/%s\n  checkpath -d -m 0755 /var/log/%s\n  checkpath -d -m 0755 -o %s:%s %s\n  checkpath -d -m 0755 -o %s:%s %s\n}\n",
			service, service, quotedExecutable, quoteOpenRC(paths.data), pidFile, filepath.Join(paths.logs, "server.log"), filepath.Join(paths.logs, "error.log"), organization, organization, service, service, paths.run, service, service, paths.logs)
		return []serviceFile{{path: "/etc/init.d/" + service, contents: contents, executable: true}}, nil
	case SysV:
		contents := fmt.Sprintf("#!/bin/sh\n### BEGIN INIT INFO\n# Provides:          %s\n# Required-Start:    $network $remote_fs $syslog\n# Required-Stop:     $network $remote_fs $syslog\n# Default-Start:     2 3 4 5\n# Default-Stop:      0 1 6\n# Short-Description: %s\n# Description:       %s daemon\n### END INIT INFO\n\nNAME=%s\nDAEMON=%s\nDAEMON_USER=%s\nPIDFILE=%s\nLOGFILE=%s\nHOME=%s\nexport HOME\n\ncase \"$1\" in\n    start)\n        echo \"Starting $NAME...\"\n        mkdir -p \"$(dirname \"$LOGFILE\")\"\n        chown -R \"$DAEMON_USER:$DAEMON_USER\" \"$(dirname \"$LOGFILE\")\"\n        start-stop-daemon --start --quiet --background --make-pidfile --pidfile \"$PIDFILE\" --exec \"$DAEMON\" --no-close >> \"$LOGFILE\" 2>&1\n        ;;\n    stop)\n        echo \"Stopping $NAME...\"\n        start-stop-daemon --stop --quiet --pidfile \"$PIDFILE\" --retry 30\n        rm -f -- \"$PIDFILE\"\n        ;;\n    restart)\n        $0 stop\n        sleep 1\n        $0 start\n        ;;\n    status)\n        if [ -f \"$PIDFILE\" ] && kill -0 \"$(cat \"$PIDFILE\")\" 2>/dev/null; then\n            echo \"$NAME is running (pid $(cat \"$PIDFILE\"))\"\n            exit 0\n        else\n            echo \"$NAME is stopped\"\n            exit 3\n        fi\n        ;;\n    *)\n        echo \"Usage: $0 {start|stop|restart|status}\" >&2\n        exit 2\n        ;;\nesac\nexit 0\n",
			service, service, service, service, quoteOpenRC(executable), service, pidFile, filepath.Join(paths.logs, "server.log"), paths.data)
		return []serviceFile{{path: "/etc/init.d/" + service, contents: contents, executable: true}}, nil
	case Runit:
		root := "/etc/sv/" + service
		return []serviceFile{
			{path: filepath.Join(root, "run"), contents: "#!/bin/sh\nexec " + quotedExecutable + " 2>&1\n", executable: true},
			{path: filepath.Join(root, "log", "run"), contents: "#!/bin/sh\nexec svlogd -tt " + quoteOpenRC(paths.logs) + "\n", executable: true},
		}, nil
	case S6:
		root := "/etc/s6/sv/" + service
		return []serviceFile{
			{path: filepath.Join(root, "run"), contents: "#!/bin/sh\nexec " + quotedExecutable + " 2>&1\n", executable: true},
			{path: filepath.Join(root, "log", "run"), contents: "#!/bin/sh\nexec s6-log n10 s1000000 " + quoteOpenRC(paths.logs) + "\n", executable: true},
		}, nil
	case RCD:
		contents := fmt.Sprintf("#!/bin/sh\n\n# PROVIDE: %s\n# REQUIRE: NETWORKING\n# KEYWORD: shutdown\n\n. /etc/rc.subr\n\nname=%s\nrcvar=%s_enable\npidfile=%s\ncommand=/usr/sbin/daemon\ncommand_args=\"-P ${pidfile} -r -f %s\"\nstart_precmd=%s_prestart\nexport HOME=%s\n\n%s_prestart()\n{\n    install -d -m 0755 %s %s\n}\n\nload_rc_config $name\nrun_rc_command \"$1\"\n",
			service, service, service, pidFile, quoteOpenRC(executable), service, quoteOpenRC(paths.data), service, paths.run, paths.logs)
		return []serviceFile{{path: "/usr/local/etc/rc.d/" + service, contents: contents, executable: true}}, nil
	case Launchd:
		contents := fmt.Sprintf("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n    <key>Label</key>\n    <string>%s</string>\n    <key>ProgramArguments</key>\n    <array>\n        <string>%s</string>\n    </array>\n    <key>RunAtLoad</key>\n    <true/>\n    <key>KeepAlive</key>\n    <true/>\n    <key>StandardOutPath</key>\n    <string>%s</string>\n    <key>StandardErrorPath</key>\n    <string>%s</string>\n</dict>\n</plist>\n", xmlEscape(plistName), xmlEscape(executable), xmlEscape(filepath.Join(paths.logs, "stdout.log")), xmlEscape(filepath.Join(paths.logs, "stderr.log")))
		return []serviceFile{{path: "/Library/LaunchDaemons/" + plistName + ".plist", contents: contents}}, nil
	default:
		return nil, ErrUnavailable
	}
}

func systemdEscape(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "\"", "\\\"")
	value = strings.ReplaceAll(value, "%", "%%")
	return value
}

func xmlEscape(value string) string {
	var escaped strings.Builder
	if err := xml.EscapeText(&escaped, []byte(value)); err != nil {
		return ""
	}
	return escaped.String()
}
