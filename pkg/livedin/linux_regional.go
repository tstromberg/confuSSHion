package livedin

import (
	"fmt"
	"strings"
	"time"
)

func (s *seeder) seedOpenSUSE() {
	s.prependOrPut("/home/suse/.bash_history", "suse", "users", 0o600, epochRecent,
		"hostnamectl\nzypper lr -u\ndf -h\nls -la ~/Documents\nexit\n")
	s.prependOrPut("/home/admin/.bash_history", "admin", "users", 0o600, epochToday,
		"sudo snapper list\nsudo zypper ps -s\nsystemctl --failed\njournalctl -u sshd -n 30\nexit\n")
	s.prependOrPut("/home/deploy/.bash_history", "deploy", "users", 0o600, epochRecent,
		"docker ps\nsystemctl status opsportal.service\ncurl -I http://localhost:3000/\nexit\n")
	s.putFile("/etc/chrony.conf", "root", "root", 0o644, epochInstall,
		"# Physikalisch-Technische Bundesanstalt (PTB Braunschweig)\n"+
			"server ptbtime1.ptb.de iburst\n"+
			"server ptbtime2.ptb.de iburst\n"+
			"driftfile /var/lib/chrony/drift\nmakestep 1.0 3\nrtcsync\n")
	s.putFile("/etc/sysconfig/clock", "root", "root", 0o644, epochInstall,
		"TIMEZONE=\"Europe/Berlin\"\nDEFAULT_TIMEZONE=\"Europe/Berlin\"\n")
	s.putFile("/etc/sysconfig/network/ifcfg-eth0", "root", "root", 0o644, epochInstall,
		fmt.Sprintf("BOOTPROTO='static'\nSTARTMODE='auto'\nIPADDR='%s/24'\n", s.ipv4))
	s.putFile("/etc/zypp/repos.d/repo-oss.repo", "root", "root", 0o644, epochInstall,
		"[repo-oss]\nname=Haupt-Repository (OSS)\nenabled=1\nautorefresh=1\n"+
			"baseurl=https://ftp.gwdg.de/pub/opensuse/distribution/leap/15.6/repo/oss/\ntype=rpm-md\ngpgcheck=1\n")
	s.putFile("/etc/zypp/repos.d/repo-update.repo", "root", "root", 0o644, epochInstall,
		"[repo-update]\nname=Hauptaktualisierungs-Repository\nenabled=1\nautorefresh=1\n"+
			"baseurl=https://ftp.gwdg.de/pub/opensuse/update/leap/15.6/oss/\ntype=rpm-md\ngpgcheck=1\n")
	s.putFile("/etc/snapper/configs/root", "root", "root", 0o640, epochInstall,
		"SUBVOLUME=\"/\"\nFSTYPE=\"btrfs\"\nNUMBER_CLEANUP=\"yes\"\nNUMBER_LIMIT=\"10\"\nTIMELINE_CREATE=\"yes\"\n")
	s.putFile("/.snapshots/42/info.xml", "root", "root", 0o644, epochMaint,
		"<?xml version=\"1.0\"?>\n<snapshot><type>pre</type><num>42</num>"+
			"<date>2026-11-15 03:00:11</date><description>zypp(zypper)</description></snapshot>\n")
	s.putFile("/.snapshots/43/info.xml", "root", "root", 0o644, epochMaint,
		"<?xml version=\"1.0\"?>\n<snapshot><type>post</type><num>43</num><pre_num>42</pre_num><date>2026-11-15 03:01:48</date></snapshot>\n")

	s.putFile("/home/ops/Documents/wartungsfenster-rz2.txt", "ops", "ops", 0o644, epochRecent,
		fmt.Sprintf("Wartungsfenster Rechenzentrum Nuernberg RZ2 (%s)\n"+
			"- Patchday: jeden dritten Sonntag 02:00-04:00 MEZ (zypper patch)\n"+
			"- Vor Kernel-Update Snapper-Snapshot pruefen (snapper list)\n"+
			"- Bei Stoerung Rufbereitschaft +49 911 5550192 informieren\n", s.host))
	s.putFile("/home/ops/Documents/uebergabe-nbg-2026-Q4.md", "ops", "ops", 0o644, epochRecent,
		fmt.Sprintf("# Schichtuebergabe Q4/2026 — %s\n\n"+
			"- Btrfs-Scrub auf /dev/nvme0n1p2 ohne Fehler abgeschlossen.\n"+
			"- PostgreSQL 16 (susedb) Sicherung laeuft taeglich um 02:30 MEZ.\n"+
			"- TODO (mweber): Docker TCP-Socket :2375 nach CI-Umstellung auf mTLS umstellen.\n", s.host))
	s.putFile("/home/ops/Documents/rack-inventar-nbg.csv", "ops", "ops", 0o644, epochInstall,
		fmt.Sprintf("hostname,ip,standort,rack,modell,bemerkung\n"+
			"%s,%s,Nuernberg-RZ2,B08-U14,FUJITSU PRIMERGY RX2530 M6,Primaerserver\n"+
			"nbg-jump-01,%s,Nuernberg-RZ2,B08-U02,FUJITSU PRIMERGY RX1330 M5,Bastion\n"+
			"nbg-nas-01,%s,Nuernberg-RZ2,B09-U20,Synology RS3621RPxs,Backup-Ziel\n",
			s.host, s.ipv4, s.jumpIP, s.peerIP(50)))
	s.putFile("/home/ops/scripts/snapper-audit.sh", "ops", "ops", 0o755, epochMaint,
		"#!/bin/bash\n# Prueft Btrfs-Auslastung und Snapper-Snapshots\nset -euo pipefail\n"+
			"snapper list\nbtrfs filesystem usage -h /\n")

	s.putFile("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"zypper lr",
		"zypper patch --dry-run",
		"snapper list",
		"btrfs subvolume list /",
		"aa-status",
		"wicked show all",
		"systemctl status docker postgresql apache2",
		"tail -n 30 /var/log/messages",
	}, "\n")+"\n")
	s.putFile("/home/ops/.bash_history", "ops", "ops", 0o600, epochToday, strings.Join([]string{
		"ls -la ~/Documents",
		"./scripts/snapper-audit.sh",
		"docker ps",
		"timedatectl",
	}, "\n")+"\n")
	s.putFile("/home/mweber/.bash_history", "mweber", "users", 0o600, epochRecent,
		"cat /etc/systemd/system/docker.service.d/override.conf\ndocker images\nexit\n")

	s.seedSSHKnownHosts("/root/.ssh", "root", "root", []string{s.jumpIP, s.peerIP(50), "nbg-jump-01.nbg.corp.de"})
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", []string{s.jumpIP, s.peerIP(50)})
	s.seedUnixDotfiles("/root", "root", "root", "bash")
	s.seedUnixDotfiles("/home/ops", "ops", "ops", "bash")
	s.seedBoringDocs("/home/ops/Documents", "ops", "ops", false)
	s.seedMySQLBackupSiblings("root")
	s.seedTmpDebris("root")

	msg := s.buildSSHNoiseLines(true, "sshd", "mweber") +
		fmt.Sprintf("%s %s systemd[1]: Started Timeline of Snapper Snapshots.\n", formatLogTime(s.mtime(epochToday), true), s.host)
	s.putFile("/var/log/messages", "root", "root", 0o640, epochToday, msg)
	s.putFile("/var/log/zypp/history", "root", "root", 0o640, epochMaint,
		"2026-11-15 03:00:24|install|kernel-default|6.4.0-150600.23.25.1|x86_64|root@nbg-suse-01|repo-sle-update|\n"+
			"2026-11-15 03:01:12|install|openssh-server|9.6p1-150600.5.9.1|x86_64|root@nbg-suse-01|repo-sle-update|\n")
	s.putFile("/var/log/zypper.log", "root", "root", 0o640, epochMaint,
		"2026-11-15 03:00:11 <1> nbg-suse-01(4821) [zypper] main.cc(main):74 zypper patch --non-interactive\n")
}

func (s *seeder) seedAlmaLinuxUA() {
	s.prependOrPut("/home/alma/.bash_history", "alma", "alma", 0o600, epochRecent,
		"cat /etc/almalinux-release\nlsblk\nfree -h\ndnf repolist\nexit\n")
	s.prependOrPut("/home/admin/.bash_history", "admin", "admin", 0o600, epochToday,
		"sestatus\nsudo firewall-cmd --list-all\nsudo journalctl -u sshd -n 30\nsystemctl --failed\nexit\n")
	s.prependOrPut("/home/deploy/.bash_history", "deploy", "deploy", 0o600, epochRecent,
		"podman ps\nsystemctl status opsportal.service\ncurl -I http://localhost:3000/\nexit\n")
	s.putFile("/etc/chrony.conf", "root", "root", 0o644, epochInstall,
		"# Українські NTP-сервери (UA-IX)\n"+
			"server ntp.time.in.ua iburst\n"+
			"server ntp2.time.in.ua iburst\n"+
			"driftfile /var/lib/chrony/drift\nmakestep 1.0 3\nrtcsync\n")
	s.putFile("/etc/yum.repos.d/almalinux-ua.repo", "root", "root", 0o644, epochInstall,
		"[baseos]\nname=AlmaLinux 9 - BaseOS (mirror.mirohost.net)\n"+
			"baseurl=https://mirror.mirohost.net/almalinux/9/BaseOS/x86_64/os/\nenabled=1\ngpgcheck=1\n\n"+
			"[appstream]\nname=AlmaLinux 9 - AppStream (mirror.mirohost.net)\n"+
			"baseurl=https://mirror.mirohost.net/almalinux/9/AppStream/x86_64/os/\nenabled=1\ngpgcheck=1\n")
	s.putFile("/etc/ups/upsmon.conf", "root", "nut", 0o640, epochInstall,
		"# Моніторинг ДБЖ стійки UA-07 (ДЦ Парковий)\n"+
			"MONITOR apc-rack-ua07@localhost 1 upsmon Ky1vUPS_2026! primary\n"+
			"MINSUPPLIES 1\nSHUTDOWNCMD \"/sbin/shutdown -h +0\"\n")

	s.putFile("/home/ops/Documents/регламент-обслуговування.txt", "ops", "ops", 0o644, epochRecent,
		fmt.Sprintf("Регламент технічного обслуговування (%s, ДЦ Київ Парковий)\n"+
			"- Вікно оновлень: неділя 03:00-05:00 EET (dnf update --security)\n"+
			"- Перевірка ДБЖ та ДГУ: upsc apc-rack-ua07@localhost\n"+
			"- Резервне копіювання PostgreSQL (kyivdb) щоночі о 02:15 EET на NAS у Львові.\n", s.host))
	s.putFile("/home/ops/Documents/журнал-живлення-дц.md", "ops", "ops", 0o644, epochRecent,
		"# Журнал тестування резервного живлення (ДЦ Київ)\n\n"+
			"- 2026-11-10 04:12 EET: короткочасний перехід на ДБЖ (14 сек), автоматичний запуск ДГУ №2.\n"+
			"- Втрат живлення стійки UA-07 не зафіксовано, заряд батареї 100%.\n"+
			"- Наступний плановий тест ДГУ: 2026-12-08.\n")
	s.putFile("/home/ops/Documents/інвентар-стійок.csv", "ops", "ops", 0o644, epochInstall,
		fmt.Sprintf("hostname,ip,dc,rack,model,notes\n"+
			"%s,%s,Київ-Парковий,UA-07-U16,Dell PowerEdge R650,Основний вузол\n"+
			"kyiv-bastion-01,%s,Київ-Парковий,UA-07-U02,Dell PowerEdge R350,Бастіон\n"+
			"lviv-dr-nas01,%s,Львів-DR,LV-02-U10,Supermicro SSG-6029P,Резервне сховище\n",
			s.host, s.ipv4, s.jumpIP, s.peerIP(50)))
	s.putFile("/home/ops/scripts/ups-telegram-alert.sh", "ops", "ops", 0o755, epochMaint,
		"#!/bin/bash\n# Сповіщення про стан ДБЖ у черговий Telegram-чат\nset -euo pipefail\n"+
			"source /home/ops/scripts/alert.env\n"+
			"STATUS=$(upsc apc-rack-ua07@localhost ups.status)\n"+
			"echo \"$(date -Iseconds) UPS status=$STATUS\"\n")

	s.putFile("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"dnf repolist",
		"upsc apc-rack-ua07@localhost",
		"getenforce",
		"firewall-cmd --list-all",
		"systemctl status nut-monitor docker postgresql httpd",
		"tail -n 30 /var/log/ups-power.log",
	}, "\n")+"\n")
	s.putFile("/home/ops/.bash_history", "ops", "ops", 0o600, epochToday, strings.Join([]string{
		"ls -la ~/Documents",
		"./scripts/ups-telegram-alert.sh",
		"docker ps",
		"timedatectl",
	}, "\n")+"\n")
	s.putFile("/home/okovalenko/.bash_history", "okovalenko", "okovalenko", 0o600, epochRecent,
		"cat /etc/systemd/system/docker.service.d/override.conf\ndocker ps\nexit\n")

	s.seedSSHKnownHosts("/root/.ssh", "root", "root", []string{s.jumpIP, s.peerIP(50), "kyiv-bastion-01.kyiv.ua-infra.local"})
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", []string{s.jumpIP, s.peerIP(50)})
	s.seedUnixDotfiles("/root", "root", "root", "bash")
	s.seedUnixDotfiles("/home/ops", "ops", "ops", "bash")
	s.seedBoringDocs("/home/ops/Documents", "ops", "ops", false)
	s.seedMySQLBackupSiblings("root")
	s.seedTmpDebris("root")

	s.putFile("/var/log/ups-power.log", "nut", "nut", 0o644, epochRecent,
		"2026-11-10T04:12:03+02:00 kyiv-alma-01 upsmon[942]: UPS apc-rack-ua07@localhost on battery (230.1V -> 0V)\n"+
			"2026-11-10T04:12:17+02:00 kyiv-alma-01 upsmon[942]: UPS apc-rack-ua07@localhost on line power (generator #2 online, 230.4V)\n")
	s.putFile("/var/log/secure", "root", "root", 0o600, epochToday, s.buildSSHNoiseLines(false, "sshd", "okovalenko"))
	s.putFile("/var/log/messages", "root", "root", 0o600, epochToday,
		fmt.Sprintf("%s %s upsmon[942]: UPS apc-rack-ua07@localhost status OL (battery 100%%)\n",
			formatLogTime(s.mtime(epochToday), false), s.host))
	s.putFile("/var/log/dnf.log", "root", "root", 0o644, epochMaint,
		"2026-11-12T03:04:11+0200 INFO --- logging initialized ---\n2026-11-12T03:04:39+0200 INFO Complete!\n")
}

func (s *seeder) seedAstraLinux() {
	s.putFile("/etc/chrony/chrony.conf", "root", "root", 0o644, epochInstall,
		"# Эталонные серверы времени ВНИИФТРИ\n"+
			"server ntp1.vniiftri.ru iburst\n"+
			"server ntp2.vniiftri.ru iburst\n"+
			"driftfile /var/lib/chrony/chrony.drift\nmakestep 1 3\nrtcsync\n")
	s.putFile("/etc/apt/sources.list", "root", "root", 0o644, epochInstall,
		"deb https://dl.astralinux.ru/astra/frozen/1.7_x86-64/1.7.5/repository-main 1.7_x86-64 main contrib non-free\n"+
			"deb https://dl.astralinux.ru/astra/frozen/1.7_x86-64/1.7.5/repository-update 1.7_x86-64 main contrib non-free\n"+
			"deb https://dl.astralinux.ru/astra/frozen/1.7_x86-64/1.7.5/repository-base 1.7_x86-64 main contrib non-free\n")
	s.putFile("/etc/apt/sources.list.d/astra-docker.list", "root", "root", 0o644, epochInstall,
		"deb https://repo.msk.corp.ru/astra/1.7.5/docker 1.7_x86-64 main\n")
	s.putFile("/etc/parsec/aud.conf", "root", "root", 0o640, epochInstall,
		"# Конфигурация подсистемы аудита PARSEC\nLOG_FILE=/var/log/parsec/audit.log\nLOG_EXEC=yes\nLOG_MAC_DENY=yes\n")
	s.putFile("/etc/ssh/sshd_config.ucf-old", "root", "root", 0o644, epochInstall,
		"# Сохранено ucf перед обновлением openssh-server 1:8.4p1-5+astra2\n"+
			"Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nUsePAM yes\n")
	s.putFile("/var/spool/cron/crontabs/root", "root", "crontab", 0o600, epochMaint,
		"# Регламентные задачи сервера "+s.host+" (ЦОД Москва-М9)\n"+
			"15 2 * * * /home/ops/scripts/parsec-audit.sh >> /var/log/parsec/audit.log 2>&1\n"+
			"30 3 * * 1 /home/ops/scripts/check-gost-certs.sh >> /var/log/syslog 2>&1\n")
	s.putFile("/var/spool/mail/root", "root", "mail", 0o600, epochToday,
		fmt.Sprintf("From root@%s.msk.corp.ru %s\nTo: root@%s.msk.corp.ru\n"+
			"Subject: Cron <root@%s> /home/ops/scripts/check-gost-certs.sh\n\n"+
			"Контейнер Рутокен ЭЦП (ksc-msk-m9-2026): действителен до 2027-06-14.\n"+
			"PARSEC МКЦ/МРД/ЗПС: ACTIVE (режим 2 — Смоленск).\n",
			s.host, s.mtime(epochToday).Format(time.ANSIC), s.host, s.host))

	s.seedAstraUsers()
	s.seedAstraLogs()
}

func (s *seeder) seedAstraUsers() {
	s.putFile("/home/ops/Documents/регламент-мрд-parsec.txt", "ops", "ops", 0o644, epochRecent,
		fmt.Sprintf("Регламент эксплуатации МРД/МКЦ PARSEC (%s, ЦОД Москва-М9)\n"+
			"- Уровень защищённости: 2 (Смоленск), МКЦ/МРД/ЗПС активны.\n"+
			"- Перед установкой обновлений проверять подписи ГОСТ (astra-digsig-control status).\n"+
			"- Аудит нарушений МРД: /var/log/parsec/audit.log\n", s.host))
	s.putFile("/home/ops/Documents/чек-лист-фстэк.txt", "ops", "ops", 0o644, epochRecent,
		"Чек-лист подготовки к проверке ФСТЭК (Astra Linux SE 1.7.5)\n"+
			"[x] astra-modeswitch get == 2\n"+
			"[x] astra-mic-control status == ACTIVE\n"+
			"[x] astra-mac-control status == ACTIVE\n"+
			"[x] astra-digsig-control status == ACTIVE\n"+
			"[x] csptest -keyset -enum_cont (Рутокен ЭЦП виден через pcscd)\n"+
			"[x] Синхронизация времени с ntp1.vniiftri.ru\n"+
			"[ ] Закрыть временный TCP-порт Docker 2375 после завершения тестов (asokolov)\n")
	s.putFile("/home/ops/Documents/журнал-обновлений-1.7.5.md", "ops", "ops", 0o644, epochMaint,
		fmt.Sprintf("# Журнал обновлений %s (Astra Linux SE 1.7.5)\n\n"+
			"- 2026-10-12: Установлен КриптоПро CSP 5.0 R2 (5.0.12900) и модуль Рутокен ЭЦП.\n"+
			"- 2026-11-08: Применён бюллетень безопасности 1.7.5.16 (astra-safepolicy, openssh-server).\n"+
			"- 2026-11-19: Проверена работа доменного входа ALD Pro (msk-ald-01.msk.corp.ru).\n", s.host))
	s.putFile("/home/ops/Documents/продление-гост-сертификатов.md", "ops", "ops", 0o644, epochRecent,
		"# Памятка по продлению сертификата ГОСТ Р 34.10-2012\n\n"+
			"1. Проверить токен: `lsusb | grep Rutoken` и `systemctl status pcscd`\n"+
			"2. Проверить контейнер: `/opt/cprocsp/bin/amd64/csptest -keyset -enum_cont -fqcn -verifyc`\n"+
			"3. Текущий контейнер: `\\\\.\\Aktiv Co. Rutoken ECP 00 00\\ksc-msk-m9-2026`\n")
	s.putFile("/home/ops/Documents/реестр-стоек-м9.csv", "ops", "ops", 0o644, epochInstall,
		fmt.Sprintf("hostname,ip,dc,rack,hardware,role\n"+
			"%s,%s,Москва-М9,D12-U08,Aquarius T50 D112CF,Основной сервер\n"+
			"msk-bastion-01,%s,Москва-М9,D12-U02,Aquarius T40,Шлюз администрирования\n"+
			"msk-ald-01,%s,Москва-М9,D12-U04,Aquarius T50,Контроллер домена ALD Pro\n",
			s.host, s.ipv4, s.jumpIP, s.peerIP(10)))
	s.putFile("/home/ops/scripts/parsec-audit.sh", "ops", "ops", 0o755, epochMaint,
		"#!/bin/bash\n# Проверка состояния PARSEC и целостности\nset -euo pipefail\n"+
			"astra-modeswitch get\nastra-mic-control status\nastra-mac-control status\nastra-digsig-control status\npdp-id\n")
	s.putFile("/home/ops/scripts/check-gost-certs.sh", "ops", "ops", 0o755, epochMaint,
		"#!/bin/bash\n# Проверка контейнера ГОСТ Р 34.10-2012 на Рутокен ЭЦП\nset -euo pipefail\n"+
			"/opt/cprocsp/bin/amd64/csptest -keyset -enum_cont -fqcn -verifyc\n")

	const astraBashrc = "# ~/.bashrc: Astra Linux SE 1.7.5\n[ -z \"$PS1\" ] && return\n" +
		"export LANG=ru_RU.UTF-8\nexport PATH=\"$PATH:/opt/cprocsp/bin/amd64\"\n" +
		"alias ll='ls -alF'\nalias la='ls -A'\n"
	for _, u := range []struct{ home, user, group string }{
		{"/root", "root", "root"},
		{"/home/ops", "ops", "ops"},
		{"/home/astra", "astra", "astra"},
		{"/home/asokolov", "asokolov", "asokolov"},
		{"/home/emorozova", "emorozova", "emorozova"},
		{"/home/admin", "admin", "admin"},
		{"/home/deploy", "deploy", "deploy"},
	} {
		s.putFile(u.home+"/.bashrc", u.user, u.group, 0o644, epochInstall, astraBashrc)
	}
	s.putFile("/home/astra/Documents/aldpro-domain-notes.txt", "astra", "astra", 0o644, epochMaint,
		"Домен ALD Pro: msk.corp.ru (контроллер msk-ald-01.msk.corp.ru)\n"+
			"Проверка билета Kerberos: klist\nКонфигурация: /etc/ald/ald.conf, /etc/krb5.conf\n")
	s.putFile("/home/asokolov/notes-docker-m9.txt", "asokolov", "asokolov", 0o644, epochRecent,
		"Заметки по Docker на "+s.host+":\n- Образы тянем из внутреннего реестра repo.msk.corp.ru.\n"+
			"- После проверки CI вернуть dockerd на unix-сокет (закрыть 2375).\n")
	s.putFile("/home/emorozova/передача-дел.txt", "emorozova", "emorozova", 0o644, epochMaint,
		"Передача дел перед переводом в отдел ИБ (Е. Морозова -> А. Соколов):\n"+
			"- Доступ к Рутокен ЭЦП и продлению ГОСТ-сертификата описан в /home/ops/Documents/продление-гост-сертификатов.md.\n"+
			"- Мою учётную запись прошу заблокировать после закрытия заявки ITSM-4821.\n")

	s.putFile("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"cat /etc/astra_version",
		"astra-modeswitch get",
		"astra-mic-control status",
		"astra-digsig-control status",
		"pdp-id",
		"pdp-ls /etc/parsec",
		"csptest -keyset -enum_cont -fqcn -verifyc",
		"pg_lsclusters",
		"systemctl status parsec-audit pcscd docker postgresql@15-main apache2",
	}, "\n")+"\n")
	s.putFile("/home/ops/.bash_history", "ops", "ops", 0o600, epochToday, strings.Join([]string{
		"ls -la ~/Documents",
		"./scripts/parsec-audit.sh",
		"./scripts/check-gost-certs.sh",
		"docker ps",
		"timedatectl",
	}, "\n")+"\n")
	s.putFile("/home/astra/.bash_history", "astra", "astra", 0o600, epochRecent,
		"cat /etc/ald/ald.conf\nufw status\nsystemctl status ssh\nexit\n")
	s.putFile("/home/asokolov/.bash_history", "asokolov", "asokolov", 0o600, epochRecent,
		"cat /etc/systemd/system/docker.service.d/override.conf\ndocker ps\ncat ~/notes-docker-m9.txt\nexit\n")
	s.putFile("/home/admin/.bash_history", "admin", "admin", 0o600, epochRecent,
		"df -h\nfree -h\nuptime\nexit\n")
	s.putFile("/home/deploy/.bash_history", "deploy", "deploy", 0o600, epochRecent,
		"docker images\npg_lsclusters\nexit\n")

	s.seedSSHKnownHosts("/root/.ssh", "root", "root", []string{s.jumpIP, s.peerIP(10), "msk-bastion-01.msk.corp.ru", "msk-ald-01.msk.corp.ru"})
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", []string{s.jumpIP, s.peerIP(10)})
	s.seedAstraDotfiles("/root", "root", "root")
	s.seedAstraDotfiles("/home/ops", "ops", "ops")
	s.seedMySQLBackupSiblings("root")
	s.seedTmpDebris("root")
}

func (s *seeder) seedAstraDotfiles(home, owner, group string) {
	s.putFile(home+"/.lesshst", owner, group, 0o600, epochRecent,
		".less-history-file:\n.search\n\"DENY\n\"parsec\n\"timeout\n\"error\n")
	s.putFile(home+"/.viminfo", owner, group, 0o600, epochRecent,
		"# This viminfo file was generated by Vim 8.1.\n"+
			"# You may edit it if you're careful!\n\n:q!\n:wq\n/parsec\n/gost\n")
	s.putFile(home+"/.wget-hsts", owner, group, 0o644, epochMaint,
		"# HSTS 1.0 Known Hosts database for GNU Wget.\n"+
			"dl.astralinux.ru\t0\t1\t1761004800\t31536000\n")
}

func (s *seeder) seedAstraLogs() {
	s.putFile("/var/log/auth.log", "root", "adm", 0o640, epochToday, s.buildSSHNoiseLines(false, "sshd", "asokolov"))
	s.putSynthetic("/var/log/auth.log.2.gz", "root", "adm", 0o640, epochRecent, magicGzip, 14*1024, 38*1024)
	s.putFile("/var/log/syslog", "root", "adm", 0o640, epochToday,
		fmt.Sprintf("%s %s parsec-audit[742]: MAC/MIC integrity check OK (mode=2, mic=63, digsig=ACTIVE)\n"+
			"%s %s pcscd[768]: 00000000 reader Aktiv Co. Rutoken ECP 00 00 ready\n",
			formatLogTime(s.mtime(epochToday), false), s.host,
			formatLogTime(s.mtime(epochToday), false), s.host))
	s.putSynthetic("/var/log/syslog.2.gz", "root", "adm", 0o640, epochRecent, magicGzip, 28*1024, 64*1024)
	s.putFile("/var/log/parsec/audit.log", "root", "adm", 0o640, epochToday,
		fmt.Sprintf("%s parsec-audit: uid=0 auid=1002 level=0:0 ilev=63 action=exec path=/usr/bin/pdp-id result=ALLOW\n"+
			"%s parsec-audit: uid=0 auid=0 level=0:0 ilev=63 action=digsig path=/opt/cprocsp/bin/amd64/csptest result=VALID\n",
			formatLogTime(s.mtime(epochToday), true), formatLogTime(s.mtime(epochToday), true)))
	s.putSynthetic("/var/log/parsec/audit.log.1.gz", "root", "adm", 0o640, epochRecent, magicGzip, 18*1024, 42*1024)
	s.putFile("/var/log/dpkg.log", "root", "root", 0o644, epochMaint,
		"2026-11-08 04:10:12 status installed astra-safepolicy:amd64 1.7.5+se16\n"+
			"2026-11-08 04:10:19 status installed astra-digsig-control:amd64 1.7.5+se16\n"+
			"2026-11-08 04:10:34 status installed openssh-server:amd64 1:8.4p1-5+astra2\n")
	s.putFile("/var/log/apt/history.log", "root", "root", 0o644, epochMaint,
		"Start-Date: 2026-11-08  04:09:44\nCommandline: apt-get upgrade -y\n"+
			"Upgrade: astra-safepolicy:amd64 (1.7.5+se15, 1.7.5+se16), openssh-server:amd64 (1:8.4p1-5+astra1, 1:8.4p1-5+astra2)\n"+
			"End-Date: 2026-11-08  04:10:41\n")
}

func (s *seeder) seedRedStar() {
	s.putFile("/etc/ntp.conf", "root", "root", 0o644, epochInstall,
		"# 광명망 표준시간 봉사기 (조선콤퓨터쎈터 개성)\ndriftfile /var/lib/ntp/drift\n"+
			"restrict default kod nomodify notrap nopeer noquery\nserver ntp.kcc.kp iburst\n")
	s.putFile("/etc/yum.repos.d/redstar-kcc.repo", "root", "root", 0o644, epochInstall,
		"[redstar-base]\nname=Red Star OS 3.0 Server - Base (KCC)\n"+
			"baseurl=http://repo.kcc.kp/redstar/3.0/server/i386/\nenabled=1\ngpgcheck=1\n\n"+
			"[redstar-updates]\nname=Red Star OS 3.0 Server - Updates (KCC)\n"+
			"baseurl=http://repo.kcc.kp/redstar/3.0/updates/i386/\nenabled=1\ngpgcheck=1\n")
	s.putFile("/etc/sysconfig/iptables", "root", "root", 0o600, epochInstall,
		"*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n"+
			"-A INPUT -i lo -j ACCEPT\n"+
			"-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n"+
			"-A INPUT -s 10.76.0.0/16 -p tcp --dport 22 -j ACCEPT\n"+
			"-A INPUT -p tcp -m multiport --dports 80,443,5432,8000 -j ACCEPT\nCOMMIT\n")
	s.putFile("/etc/ssh/sshd_config.rpmorig", "root", "root", 0o600, epochInstall,
		"# Stock Red Star OS 3.0 OpenSSH 5.3 configuration saved before KCC hardening\n"+
			"Port 22\nProtocol 2\nPermitRootLogin yes\nPasswordAuthentication yes\nUsePAM yes\n")
	s.putFile("/root/anaconda-ks.cfg", "root", "root", 0o600, epochInstall,
		"# Kickstart file automatically generated by anaconda (Red Star OS 3.0 Server).\n"+
			"install\ncdrom\nlang ko_KP.UTF-8\nkeyboard us\n"+
			"network --onboot yes --device eth0 --bootproto static --ip "+s.ipv4+" --netmask 255.255.255.0\n"+
			"timezone --utc Asia/Pyongyang\nselinux --enforcing\nauthconfig --enableshadow --passalgo=sha512\n"+
			"bootloader --location=mbr --driveorder=sda\n"+
			"%packages\n@core\n@mac\n@web-server\n@postgresql\nintcheck-server\nrssmon\n"+
			"rs-rtscan\nrs-opprc\nrs-scnprc\nrs-rsbav\npostgresql-server\nhttpd\n%end\n")
	s.putFile("/root/install.log", "root", "root", 0o644, epochInstall,
		"Installing redstar-release-server-1.0.0-0.RSS3.noarch\nInstalling kernel-2.6.32-201305.RSS3.i686\n"+
			"Installing intcheck-server-1.0-12.RSS3.i686\nInstalling rssmon-0.1-5.RSS3.i686\n"+
			"Installing rs-rtscan-3.0.4-2.RSS3.i686\nInstalling rs-opprc-3.0.2-1.RSS3.i686\n"+
			"Installing rs-scnprc-3.0.2-1.RSS3.i686\nInstalling rs-rsbav-3.0.1-4.RSS3.i686\n"+
			"Installing postgresql-server-8.4.13-1.RSS3.i686\nInstalling httpd-2.2.15-26.RSS3.i686\n"+
			"*** FINISHED INSTALLING PACKAGES ***\n")
	s.putFile("/var/spool/cron/root", "root", "root", 0o600, epochMaint,
		"# 개성 지사봉사기 정기자동작업 ("+s.host+")\n"+
			"0 2 * * * /home/ops/scripts/pg-backup.sh >> /var/log/messages 2>&1\n"+
			"30 3 * * * /home/ops/scripts/check-rtscan.sh >> /var/log/rtscan.log 2>&1\n")
	s.putFile("/var/spool/mail/root", "root", "mail", 0o600, epochToday,
		fmt.Sprintf("From root@%s.kcc.kp %s\nTo: root@%s.kcc.kp\n"+
			"Subject: Cron <root@%s> /home/ops/scripts/check-rtscan.sh\n\n"+
			"주체115년 정기점검 통보 (%s)\n"+
			"- rtscan 핵심모듈 적재 정상 (/dev/res)\n"+
			"- opprc / scnprc / rsbav 모두 가동중 (비루스 발견 0건)\n"+
			"- 표준시간 동기화: ntp.kcc.kp (10.76.1.10) 정상\n",
			s.host, s.mtime(epochToday).Format(time.ANSIC), s.host, s.host, s.host))

	s.seedRedStarUsers()
	s.seedRedStarLogs()
}

func (s *seeder) seedRedStarUsers() {
	s.putFile("/home/ops/Documents/봉사기-점검일지.txt", "ops", "ops", 0o644, epochRecent,
		fmt.Sprintf("개성 지사봉사기 점검일지 (%s) — 주체115년 11월\n"+
			"- 《붉은별》 3.0 실시간감시(rtscan/opprc/scnprc/rsbav) 정상동작 확인.\n"+
			"- PostgreSQL 8.4 자료기지(kccdb) 매일 02:00 자동보관 진행 (/var/backups).\n"+
			"- 외부망 접속 차단 유지 (광명망 10.76.0.0/16 전용).\n", s.host))
	s.putFile("/home/ops/Documents/광명망-방화벽규정.txt", "ops", "ops", 0o644, epochMaint,
		"광명망 내부봉사기 보안규정 (조선콤퓨터쎈터)\n"+
			"1. 모든 문서화일은 opprc 전자표식(KCC-KAESONG-SRV01) 정책을 유지할 것.\n"+
			"2. 꾸러미 갱신은 내부 저장소(repo.kcc.kp)만 사용할 것.\n"+
			"3. rtscan 핵심모듈 비활성화 및 해제 엄금.\n"+
			"4. 원격접속(SSH)은 광명망 관리대역 10.76.0.0/16에서만 허용.\n")
	s.putFile("/home/ops/Documents/자료기지-보관절차.txt", "ops", "ops", 0o644, epochMaint,
		"자료기지(kccdb) 보관 및 복구 절차 — 조선콤퓨터쎈터\n"+
			"- 자동보관 지령문: /home/ops/scripts/pg-backup.sh (매일 02:00 실행)\n"+
			"- 보관위치: /var/backups/kccdb-YYYYMMDD.sql.gz (최근 14일분 보관)\n"+
			"- 복구시 반드시 service httpd stop 후 postgres 사용자로 적재할 것.\n")
	s.putFile("/home/ops/Documents/주체115년-4분기-보안점검표.txt", "ops", "ops", 0o644, epochRecent,
		"주체115(2026)년 4분기 봉사기 보안점검표 ("+s.host+")\n"+
			"[완료] SELinux 강제모드 확인 (getenforce == Enforcing)\n"+
			"[완료] rtscan 핵심모듈 및 /dev/res 장치 정상\n"+
			"[완료] rsbav 비루스자료기지 갱신 (KCC-20261115)\n"+
			"[완료] 표준시간 봉사기(ntp.kcc.kp) 편차 20ms 이내\n"+
			"[완료] 퇴직자 rpak 계정 잠금 처리 확인\n")
	s.putFile("/home/ops/Documents/체계목록.csv", "ops", "ops", 0o644, epochInstall,
		fmt.Sprintf("봉사기명,IP주소,위치,용도\n"+
			"%s,%s,개성-KCC-1실,지사자료봉사기\n"+
			"kcc-ntp01,10.76.1.10,개성-KCC-1실,표준시간봉사기\n"+
			"kcc-repo01,10.76.1.20,개성-KCC-2실,꾸러미저장소\n"+
			"kcc-mail01,10.76.1.25,개성-KCC-2실,내부전자우편봉사기\n", s.host, s.ipv4))
	s.putFile("/home/ops/scripts/pg-backup.sh", "ops", "ops", 0o755, epochMaint,
		"#!/bin/sh\n# 매일 자료기지(kccdb) 보관 지령문\nset -e\n"+
			"pg_dump -U postgres kccdb | gzip > /var/backups/kccdb-$(date +%Y%m%d).sql.gz\n")
	s.putFile("/home/ops/scripts/check-rtscan.sh", "ops", "ops", 0o755, epochMaint,
		"#!/bin/sh\n# 《붉은별》3.0 감시체계 및 표준시간 점검 지령문\n"+
			"/usr/sbin/rtscan-ctl\n/sbin/service opprc status\n/sbin/service rsbav status\n/usr/bin/ntpstat\n")

	const rsBashrc = "# .bashrc — 《붉은별》봉사기용체계 3.0(갱신판 1)\nif [ -f /etc/bashrc ]; then\n\t. /etc/bashrc\nfi\n" +
		"export LANG=ko_KP.UTF-8\nalias ll='ls -l --color=auto'\n"
	const rsProfile = "# .bash_profile\nif [ -f ~/.bashrc ]; then\n\t. ~/.bashrc\nfi\nPATH=$PATH:$HOME/bin\nexport PATH\n"
	for _, u := range []struct{ home, user, group string }{
		{"/root", "root", "root"},
		{"/home/ops", "ops", "ops"},
		{"/home/kcc", "kcc", "kcc"},
		{"/home/ckim", "ckim", "ckim"},
		{"/home/rpak", "rpak", "rpak"},
		{"/home/admin", "admin", "admin"},
	} {
		s.putFile(u.home+"/.bashrc", u.user, u.group, 0o644, epochInstall, rsBashrc)
		s.putFile(u.home+"/.bash_profile", u.user, u.group, 0o644, epochInstall, rsProfile)
	}
	s.putFile("/home/kcc/Documents/저장소-동기화안내.txt", "kcc", "kcc", 0o644, epochMaint,
		"내부 꾸러미저장소(repo.kcc.kp) 동기화 안내\n"+
			"- 매월 1일·15일 03:00 yum check-update 수행\n"+
			"- 비루스검사기(rsbav) 자료기지는 /etc/rsbav/rsbav.conf 경로로 자동갱신\n")
	s.putFile("/home/ckim/작업메모.txt", "ckim", "ckim", 0o644, epochRecent,
		"작업메모 (김철수 / "+s.host+")\n"+
			"- 주체115년 11월 18일: kccdb 색인 재구축 완료, 응답속도 정상.\n"+
			"- 다음주 내나라(portal.naenara.kp) 연계표본 점검 예정.\n")
	s.putFile("/home/rpak/인계서.txt", "rpak", "rpak", 0o644, epochMaint,
		"업무인계서 (박룡호 -> 김철수)\n"+
			"- "+s.host+" 자료기지 보관지령문과 광명망 방화벽규정은 /home/ops/Documents 에 정리하였음.\n"+
			"- 전자표식 설정(/etc/opprc.conf)은 임의변경하지 말 것.\n")

	s.putFile("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"cat /etc/redstar-release",
		"date",
		"rtscan-ctl",
		"service --status-all",
		"chkconfig --list",
		"ntpstat",
		"iptables -L -n",
		"lsmod | grep rtscan",
		"tail -n 30 /var/log/rtscan.log",
	}, "\n")+"\n")
	s.putFile("/home/ops/.bash_history", "ops", "ops", 0o600, epochToday, strings.Join([]string{
		"ls -la ~/Documents",
		"./scripts/check-rtscan.sh",
		"service postgresql status",
		"service httpd status",
	}, "\n")+"\n")
	s.putFile("/home/kcc/.bash_history", "kcc", "kcc", 0o600, epochRecent,
		"yum repolist\nrpm -q rs-rsbav\nntpq -p\nexit\n")
	s.putFile("/home/ckim/.bash_history", "ckim", "ckim", 0o600, epochRecent,
		"cat /etc/security/rtscan.conf\npsql -U postgres -l\nls -lh /var/backups\nexit\n")
	s.putFile("/home/admin/.bash_history", "admin", "admin", 0o600, epochRecent,
		"df -h\nfree -m\nuptime\nexit\n")

	// OpenSSH 5.3 (EL6 / Red Star 3.0) predates ssh-ed25519; use ssh-rsa known_hosts
	// and Vim 7.2 dotfiles (no .wget-hsts since Wget 1.12 has no HSTS and host is air-gapped).
	s.seedRedStarKnownHosts("/root/.ssh", "root", "root", []string{s.jumpIP, "10.76.1.10", "10.76.1.20", "repo.kcc.kp"})
	s.seedRedStarKnownHosts("/home/ops/.ssh", "ops", "ops", []string{s.jumpIP, "10.76.1.20"})
	s.seedRedStarDotfiles("/root", "root", "root")
	s.seedRedStarDotfiles("/home/ops", "ops", "ops")
	s.seedTmpDebris("root")
}

func (s *seeder) seedRedStarKnownHosts(sshDir, owner, group string, peers []string) {
	var sb strings.Builder
	for _, peer := range peers {
		keyTail := s.fakePubKeyTail(peer) + s.fakePubKeyTail(peer+":rsa")
		fmt.Fprintf(&sb, "%s ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAQEA%s==\n", peer, keyTail)
	}
	s.putFile(sshDir+"/known_hosts", owner, group, 0o644, epochMaint, sb.String())
}

func (s *seeder) seedRedStarDotfiles(home, owner, group string) {
	s.putFile(home+"/.lesshst", owner, group, 0o600, epochRecent,
		".less-history-file:\n.search\n\"rtscan\n\"opprc\n\"error\n")
	s.putFile(home+"/.viminfo", owner, group, 0o600, epochRecent,
		"# This viminfo file was generated by Vim 7.2.\n"+
			"# You may edit it if you're careful!\n\n:q!\n:wq\n/rtscan\n/kccdb\n")
}

func (s *seeder) seedRedStarLogs() {
	ts := formatLogTime(s.mtime(epochToday), false)
	s.putFile("/var/log/rtscan.log", "root", "root", 0o640, epochToday,
		fmt.Sprintf("%s %s opprc[824]: watermark verified on /home/ops/Documents/봉사기-점검일지.txt tag=KCC-KAESONG-SRV01\n"+
			"%s %s rsbav[876]: daily scan complete (0 threats, db=KCC-20261115)\n", ts, s.host, ts, s.host))
	s.putFile("/var/log/opprc.log", "root", "root", 0o640, epochToday,
		fmt.Sprintf("%s %s opprc[824]: policy=ENFORCE device=/dev/res tag=KCC-KAESONG-SRV01 checked=142\n", ts, s.host))
	s.putFile("/var/log/rsbav.log", "root", "root", 0o640, epochToday,
		fmt.Sprintf("%s %s rsbav[876]: signature db KCC-20261115 verified via repo.kcc.kp; scanned 18420 files, 0 infected\n", ts, s.host))
	s.putFile("/var/log/audit/audit.log", "root", "root", 0o600, epochToday,
		fmt.Sprintf("type=USER_LOGIN msg=audit(%d.112:418): user pid=1440 uid=0 auid=502 ses=14 "+
			"subj=system_u:system_r:sshd_t:s0-s0:c0.c1023 msg='op=login acct=\"ckim\" exe=\"/usr/sbin/sshd\" addr=%s res=success'\n",
			s.mtime(epochToday).Unix(), s.jumpIP))
	s.putFile("/var/log/secure", "root", "root", 0o600, epochToday, s.buildSSHNoiseLines(false, "sshd", "ckim"))
	s.putSynthetic("/var/log/secure-20261122.gz", "root", "root", 0o600, epochRecent, magicGzip, 10*1024, 28*1024)
	s.putFile("/var/log/messages", "root", "root", 0o600, epochToday,
		fmt.Sprintf("%s %s scnprc[848]: process table integrity check passed\n"+
			"%s %s ntpd[932]: synchronized to 10.76.1.10, stratum 1\n", ts, s.host, ts, s.host))
	s.putSynthetic("/var/log/messages-20261122.gz", "root", "root", 0o600, epochRecent, magicGzip, 22*1024, 54*1024)
	s.putFile("/var/log/yum.log", "root", "root", 0o600, epochMaint,
		"Nov 04 03:12:08 Updated: rs-rsbav-3.0.1-4.RSS3.i686\n"+
			"Nov 04 03:12:19 Updated: naenara-cert-3.0-2.RSS3.noarch\n")
	s.putSynthetic("/var/backups/kccdb-20261128.sql.gz", "postgres", "postgres", 0o640, epochRecent, magicGzip, 96*1024, 240*1024)
	s.putSynthetic("/var/backups/kccdb-20261204.sql.gz", "postgres", "postgres", 0o640, epochToday, magicGzip, 104*1024, 256*1024)
}
