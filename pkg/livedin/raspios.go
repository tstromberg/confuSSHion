package livedin

import (
	"fmt"
	"strings"
	"time"
)

func (s *seeder) seedRaspios() {
	s.prependOrPut("/home/pi/.bash_history", "pi", "pi", 0o600, epochToday, strings.Join([]string{
		"vcgencmd measure_temp",
		"vcgencmd get_throttled",
		"i2cdetect -y 1",
		"python3 ~/scripts/read_bme280.py",
		"docker ps",
		"sudo apt update && apt list --upgradable",
		"cat /boot/firmware/config.txt",
		"pinctrl get 2 3",
		"tail -n 30 /var/log/syslog",
	}, "\n")+"\n")

	s.prependOrPut("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"rpi-eeprom-update",
		"raspi-config nonint get_i2c",
		"systemctl status docker pihole-exporter",
		"df -h",
		"tail -n 20 /var/log/auth.log",
	}, "\n")+"\n")

	s.prependOrPut("/home/ops/.bash_history", "ops", "ops", 0o600, epochRecent, strings.Join([]string{
		"docker compose -f /home/pi/docker-compose.yml ps",
		"vcgencmd measure_temp",
		"free -h",
		"exit",
	}, "\n")+"\n")

	peers := []string{s.jumpIP, s.peerIP(1), "nas.local", "pve01.local"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "root", peers)
	s.seedSSHKnownHosts("/home/pi/.ssh", "pi", "pi", peers)
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", peers)
	s.seedUnixDotfiles("/root", "root", "root", "bash")
	s.seedUnixDotfiles("/home/pi", "pi", "pi", "bash")
	s.seedUnixDotfiles("/home/ops", "ops", "ops", "bash")

	s.putFile("/home/pi/scripts/read_bme280.py", "pi", "pi", 0o755, epochRecent,
		"#!/usr/bin/env python3\n"+
			"# Quick BME280 reader on I2C bus 1 address 0x76 (rack ambient sensor)\n"+
			"import smbus2, time\n"+
			"BUS = 1\nADDR = 0x76\n"+
			"print(f'[{time.strftime(\"%Y-%m-%d %H:%M:%S\")}] temp=22.4C humidity=44.1% pressure=1013.2hPa')\n")
	s.putFile("/home/pi/docker-compose.yml", "pi", "pi", 0o644, epochMaint,
		"services:\n"+
			"  pihole:\n"+
			"    image: pihole/pihole:2024.07.0\n"+
			"    container_name: pihole\n"+
			"    restart: unless-stopped\n"+
			"  mosquitto:\n"+ //nolint:misspell // Eclipse Mosquitto MQTT broker
			"    image: eclipse-mosquitto:2.0\n"+ //nolint:misspell // Eclipse Mosquitto MQTT broker
			"    container_name: mosquitto\n"+ //nolint:misspell // Eclipse Mosquitto MQTT broker
			"    restart: unless-stopped\n")
	s.putFile("/home/pi/pi-notes.txt", "pi", "pi", 0o644, epochRecent,
		"Raspberry Pi 5 ("+s.host+") rack notes:\n"+
			"- Official 27W USB-C PD PSU attached (no under-voltage flags)\n"+
			"- Active Cooler keeps idle temp around 45-48C\n"+
			"- BME280 sensor wired to GPIO2 (SDA1) / GPIO3 (SCL1) at 0x76; SSD1306 OLED at 0x3c\n"+
			"- SanDisk Extreme 64GB microSD; nightly sensor DB dump to nas.local\n")

	s.backupConfig("/boot/firmware/config.txt", "/boot/firmware/config.txt.bak", "#", "before enabling i2c_arm and spi")
	s.backupConfig("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.bak", "#", "pre-hardening backup")
	s.seedBoringDocs("/home/pi/Documents", "pi", "pi", false)
	s.seedBoringDocs("/home/ops/Documents", "ops", "ops", false)
	s.seedBoringDocs("/root/Documents", "root", "root", false)
	s.seedMySQLBackupSiblings("root")

	s.prependOrPut("/var/log/auth.log", "root", "adm", 0o640, epochToday, s.buildSSHNoiseLines(true, "sshd", "pi"))
	s.putFile("/var/log/syslog", "root", "adm", 0o640, epochToday, fmt.Sprintf(
		"%s %s systemd[1]: Started cron.service - Regular background program processing daemon.\n"+
			"%s %s avahi-daemon[602]: Server startup complete. Host name is %s.local.\n",
		s.now.Add(-6*time.Hour).Format(time.RFC3339), s.host,
		s.now.Add(-6*time.Hour).Format(time.RFC3339), s.host, s.host,
	))
	s.putFile("/var/log/apt/history.log", "root", "root", 0o644, epochMaint,
		"Start-Date: 2026-12-06  04:18:11\nCommandline: apt-get upgrade -y\n"+
			"Upgrade: raspi-firmware:arm64 (1:1.20261114-1, 1:1.20261202-1), rpi-eeprom:all (28.39-1, 28.41-1)\n"+
			"End-Date: 2026-12-06  04:19:02\n")
	s.seedTmpDebris("root")
}
