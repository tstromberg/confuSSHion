package canary

import (
	"fmt"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const (
	mysqlAssetFilename = "mysql.sql"
	mysqlDumpFilename  = "billing_prod_2026-11-24.sql"
)

var mysqlDumpMTime = time.Date(2026, 11, 24, 3, 15, 12, 0, time.UTC)

var mysqlDumpTargets = map[string][]docTarget{
	"ubuntu-amd64": {
		{dir: "/var/backups/mysql", owner: "root", group: "root"},
		{dir: "/home/mlops", owner: "mlops", group: "mlops"},
	},
	"fedora": {
		{dir: "/var/backups/mysql", owner: "root", group: "root"},
		{dir: "/home/ops", owner: "ops", group: "ops"},
	},
	"openeuler-loongarch": {
		{dir: "/var/backups/mysql", owner: "root", group: "root"},
		{dir: "/home/ops", owner: "ops", group: "ops"},
	},
	"opensuse-leap": {
		{dir: "/var/backups/mysql", owner: "root", group: "root"},
		{dir: "/home/ops", owner: "ops", group: "ops"},
	},
	"almalinux-ua": {
		{dir: "/var/backups/mysql", owner: "root", group: "root"},
		{dir: "/home/ops", owner: "ops", group: "ops"},
	},
	"astra-linux": {
		{dir: "/var/backups/mysql", owner: "root", group: "root"},
		{dir: "/home/ops", owner: "ops", group: "ops"},
	},
	"redstar": {
		{dir: "/var/backups/mysql", owner: "root", group: "root"},
		{dir: "/home/ops", owner: "ops", group: "ops"},
	},
	"debian-riscv": {
		{dir: "/var/backups/mysql", owner: "root", group: "root"},
	},
	"raspios": {
		{dir: "/var/backups/mysql", owner: "root", group: "root"},
		{dir: "/home/pi", owner: "pi", group: "pi"},
	},
	"dragonflybsd": {
		{dir: "/var/backups/mysql", owner: "root", group: "wheel"},
	},
	"freebsd-amd64": {
		{dir: "/var/backups/mysql", owner: "root", group: "wheel"},
	},
	"solaris11": {
		{dir: "/var/backups/mysql", owner: "root", group: "root"},
		{dir: "/export/home/jwalsh", owner: "jwalsh", group: "staff"},
	},
	"aix": {
		{dir: "/var/backups/mysql", owner: "root", group: "system"},
	},
	"windows11": {
		{dir: "/C/Users/Administrator/Documents", owner: "Administrator", group: "Administrators"},
	},
	"windows-xp": {
		{dir: "/C/Documents and Settings/Administrator/My Documents", owner: "Administrator", group: "Administrators"},
	},
	"windows-server-2022": {
		{dir: "/C/Users/Administrator/Documents", owner: "Administrator", group: "Administrators"},
	},
	"windows-server-2025": {
		{dir: "/C/Users/Administrator/Documents", owner: "Administrator", group: "Administrators"},
	},
}

func addMySQLDumps(dst map[string]*vfs.Node, info env.Info) {
	targets := mysqlDumpTargets[info.Name]
	if len(targets) == 0 {
		return
	}
	snippet := loadTextAsset(mysqlAssetFilename)
	if snippet == "" {
		return
	}
	body := renderMySQLDump(info, snippet)
	for _, t := range targets {
		p := t.dir + "/" + mysqlDumpFilename
		dst[p] = &vfs.Node{
			Mode:  0o640,
			Owner: t.owner,
			Group: t.group,
			MTime: mysqlDumpMTime,
			Data:  body,
			Size:  int64(len(body)),
		}
	}
}

func renderMySQLDump(info env.Info, snippet string) []byte {
	host := info.Hostname
	if host == "" {
		host = "db-prod-01"
	}
	dump := fmt.Sprintf(`-- MySQL dump 10.13  Distrib 8.0.40, for Linux (x86_64)
--
-- Host: %s    Database: billing_prod
-- ------------------------------------------------------
-- Server version	8.0.40-0ubuntu0.24.04.1

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!50503 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;

CREATE DATABASE IF NOT EXISTS `+"`billing_prod`"+` DEFAULT CHARACTER SET utf8mb4;
USE `+"`billing_prod`"+`;

--
-- Table structure for table `+"`accounts`"+`
--

DROP TABLE IF EXISTS `+"`accounts`"+`;
CREATE TABLE `+"`accounts`"+` (
  `+"`id`"+` int NOT NULL AUTO_INCREMENT,
  `+"`company`"+` varchar(128) NOT NULL,
  `+"`billing_email`"+` varchar(128) NOT NULL,
  `+"`plan`"+` varchar(32) NOT NULL,
  `+"`monthly_usd`"+` decimal(10,2) NOT NULL,
  `+"`updated_at`"+` timestamp NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`+"`id`"+`)
) ENGINE=InnoDB AUTO_INCREMENT=1045 DEFAULT CHARSET=utf8mb4;

LOCK TABLES `+"`accounts`"+` WRITE;
INSERT INTO `+"`accounts`"+` VALUES
  (1041,'Northstar Logistics LLC','ap@northstar-freight.example','enterprise',14500.00,'2026-11-12 14:22:08'),
  (1042,'Meridian Biotech Inc','treasury@meridianbio.example','enterprise',22800.00,'2026-11-15 09:04:51'),
  (1043,'Helios Grid Systems','finance@heliosgrid.example','scale',6400.00,'2026-11-19 18:40:12'),
  (1044,'Kestrel Maritime Group','billing@kestrel-maritime.example','enterprise',19200.00,'2026-11-23 21:11:03');
UNLOCK TABLES;

--
-- Table structure for table `+"`api_credentials`"+`
--

DROP TABLE IF EXISTS `+"`api_credentials`"+`;
CREATE TABLE `+"`api_credentials`"+` (
  `+"`id`"+` int NOT NULL AUTO_INCREMENT,
  `+"`account_id`"+` int NOT NULL,
  `+"`service`"+` varchar(64) NOT NULL,
  `+"`key_prefix`"+` varchar(32) NOT NULL,
  `+"`secret_hash`"+` varchar(128) NOT NULL,
  `+"`active`"+` tinyint(1) NOT NULL DEFAULT '1',
  PRIMARY KEY (`+"`id`"+`)
) ENGINE=InnoDB AUTO_INCREMENT=208 DEFAULT CHARSET=utf8mb4;

LOCK TABLES `+"`api_credentials`"+` WRITE;
INSERT INTO `+"`api_credentials`"+` VALUES
  (205,1041,'settlement-api','pk_live_ns_94a2','sha256:6b2c9f1d0e8a4c7129f30b6a91d2e84f1c0a3b7d9e2f4a8c1b6d3e9f0a2c4b71',1),
  (206,1042,'wire-export','pk_live_mb_31f8','sha256:8f4e2a1c9b7d6034e5a8c1f2b9d4e70a3c6b8d1f4a9e2c5b7d0f3a6e8c1b4d92',1),
  (207,1044,'erp-sync','pk_live_km_77c4','sha256:3d9a7c2e5f1b8406a2c4e6f8b0d2a4c6e8f0b2d4a6c8e0f2b4d6a8c0e2f4b6d8',1);
UNLOCK TABLES;

--
-- Table structure for table `+"`payout_batches`"+`
--

DROP TABLE IF EXISTS `+"`payout_batches`"+`;
CREATE TABLE `+"`payout_batches`"+` (
  `+"`batch_id`"+` varchar(32) NOT NULL,
  `+"`account_id`"+` int NOT NULL,
  `+"`currency`"+` char(3) NOT NULL DEFAULT 'USD',
  `+"`amount`"+` decimal(12,2) NOT NULL,
  `+"`status`"+` varchar(24) NOT NULL,
  `+"`scheduled_for`"+` date NOT NULL,
  PRIMARY KEY (`+"`batch_id`"+`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

LOCK TABLES `+"`payout_batches`"+` WRITE;
INSERT INTO `+"`payout_batches`"+` VALUES
  ('ACH-2026-1124-01',1041,'USD',84250.00,'approved','2026-11-25'),
  ('ACH-2026-1124-02',1042,'USD',142900.00,'pending_release','2026-11-25'),
  ('WIRE-2026-1124-03',1044,'EUR',67500.00,'approved','2026-11-26');
UNLOCK TABLES;

--
-- Replication bootstrap state
--

%s

/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;
/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

-- Dump completed on 2026-11-24  3:15:12
`, host, snippet)
	return []byte(dump)
}
