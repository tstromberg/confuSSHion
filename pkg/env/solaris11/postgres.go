package solaris11

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// pgPID is the postmaster's process ID; its workers follow it.
const pgPID = 770

// pgFMRI is the SMF instance running the 64-bit PostgreSQL 9.3.
const pgFMRI = "svc:/application/database/postgresql_93:default_64bit"

// addPostgres installs PostgreSQL 9.3 from the Solaris 11.2 IPS repository
// (database/postgres-93), started by its SMF service and opened to the
// network with a password: what botnets such as PGMiner look for. The
// package's build details, manifest, and method are from memory and
// unverified.
func (e *Env) addPostgres(nodes map[string]*vfs.Node) {
	e.pg = pgsql.New(&pgsql.Install{
		Started:       e.BootTime.Add(31 * time.Second),
		Hostname:      e.Config.Hostname,
		Version:       "PostgreSQL 9.3.4 on sparc-sun-solaris2.11, compiled by cc: Sun C 5.12 SunOS_sparc 2011/11/16, 64-bit",
		ServerVersion: "9.3.4",
		Major:         9,
		Bin:           "/usr/postgres/9.3/bin/64",
		DataDir:       "/var/postgres/9.3/data_64",
		SocketDir:     "/tmp",
		LogFile:       "/var/postgres/9.3/data_64/server.log",
		Database:      "inventory",
		Password:      "postgres",
		// The reserved account every Solaris 11 has; AddAccount keeps the
		// image's entry when there is one.
		Account: webapp.Account{Name: "postgres", UID: 90, GID: 90, GECOS: "PostgreSQL Reserved UID", Home: "/", Shell: "/usr/bin/pfksh"},
		PID:     pgPID,
		Init:    webapp.SMF,
	})
	installed := e.BootTime.AddDate(0, 0, -212)
	e.pg.Seed(nodes, installed)
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "bin", MTime: installed.Add(-time.Hour)}
	f.Synthetic("/usr/postgres/9.3/bin/psql", "root", "bin", 0o555, webapp.MagicELF, 498_216)
	f.File("/lib/svc/manifest/application/database/postgresql_93.xml", "root", "sys", 0o444, pgManifest)
	f.File("/lib/svc/method/postgres_93", "root", "bin", 0o555, pgMethod)
	at := func(d time.Duration) string { return e.pg.Started.Add(d).UTC().Format("Jan _2 15:04:05") }
	f.MTime = e.pg.Started
	f.File("/var/svc/log/application-database-postgresql_93:default_64bit.log", "root", "root", 0o644,
		"[ "+at(-2*time.Second)+" Enabled. ]\n"+
			"[ "+at(-time.Second)+" Executing start method (\"/lib/svc/method/postgres_93 start\"). ]\n"+
			"server starting\n"+
			"[ "+at(0)+" Method \"start\" exited with status 0. ]\n")
	e.Services = append(e.Services, Service{State: "online", Since: e.pg.Started, FMRI: pgFMRI})
}

// pgDaemons returns the server's processes. Solaris /usr/bin/ps shows the
// arguments a process started with, so every backend reads as the
// postmaster; only /usr/ucb/ps would show PostgreSQL's process titles.
func (e *Env) pgDaemons() []webapp.Daemon {
	ds := e.pg.Daemons()
	for i := range ds {
		ds[i].Args = e.pg.Postmaster()
	}
	return ds
}

// pgCommands registers psql, which is not linked into /usr/bin.
func (e *Env) pgCommands(reg func(shell.Command, ...string)) {
	psql := e.pg.PsqlCommand(e.Config.Hostname, e.FQDN(), e.Config.IPv4)
	reg(psql, e.pg.Bin+"/psql", "/usr/postgres/9.3/bin/psql")
}

// PostgreSQL implements pgsql.Host.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }

const pgManifest = `<?xml version="1.0"?>
<!DOCTYPE service_bundle SYSTEM "/usr/share/lib/xml/dtd/service_bundle.dtd.1">
<!--
    Copyright (c) 2013, Oracle and/or its affiliates. All rights reserved.
-->

<service_bundle type='manifest' name='postgresql_93'>

<service
	name='application/database/postgresql_93'
	type='service'
	version='1'>

	<dependency
		name='network'
		grouping='require_all'
		restart_on='none'
		type='service'>
		<service_fmri value='svc:/milestone/network:default' />
	</dependency>

	<dependency
		name='filesystem-local'
		grouping='require_all'
		restart_on='none'
		type='service'>
		<service_fmri value='svc:/system/filesystem/local:default' />
	</dependency>

	<exec_method
		type='method'
		name='start'
		exec='/lib/svc/method/postgres_93 start'
		timeout_seconds='60' />

	<exec_method
		type='method'
		name='stop'
		exec='/lib/svc/method/postgres_93 stop'
		timeout_seconds='60' />

	<exec_method
		type='method'
		name='refresh'
		exec='/lib/svc/method/postgres_93 refresh'
		timeout_seconds='60' />

	<property_group name='general' type='framework'>
		<propval name='action_authorization' type='astring'
			value='solaris.smf.manage.postgres' />
		<propval name='value_authorization' type='astring'
			value='solaris.smf.value.postgres' />
	</property_group>

	<instance name='default_32bit' enabled='false'>
		<method_context>
			<method_credential user='postgres' group='postgres' />
		</method_context>
		<property_group name='postgresql_93' type='application'>
			<propval name='bin' type='astring'
				value='/usr/postgres/9.3/bin' />
			<propval name='data' type='astring'
				value='/var/postgres/9.3/data' />
			<propval name='log' type='astring' value='server.log' />
			<propval name='value_authorization' type='astring'
				value='solaris.smf.value.postgres' />
		</property_group>
	</instance>

	<instance name='default_64bit' enabled='false'>
		<method_context>
			<method_credential user='postgres' group='postgres' />
		</method_context>
		<property_group name='postgresql_93' type='application'>
			<propval name='bin' type='astring'
				value='/usr/postgres/9.3/bin/64' />
			<propval name='data' type='astring'
				value='/var/postgres/9.3/data_64' />
			<propval name='log' type='astring' value='server.log' />
			<propval name='value_authorization' type='astring'
				value='solaris.smf.value.postgres' />
		</property_group>
	</instance>

	<stability value='Evolving' />

	<template>
		<common_name>
			<loctext xml:lang='C'>
				PostgreSQL RDBMS version 9.3
			</loctext>
		</common_name>
		<documentation>
			<manpage title='postgres_93' section='5' />
			<doc_link name='postgresql.org'
				uri='http://postgresql.org' />
		</documentation>
	</template>

</service>

</service_bundle>
`

const pgMethod = `#!/sbin/sh
#
# Copyright (c) 2013, Oracle and/or its affiliates. All rights reserved.
#

. /lib/svc/share/smf_include.sh

# SMF_FMRI is the name of the target service. This allows multiple instances
# to use the same script.

getproparg() {
	val=` + "`svcprop -p $1 $SMF_FMRI`" + `
	[ -n "$val" ] && echo $val
}

check_data_dir() {
	if [ ! -d $PGDATA ]; then
		echo "Error: postgresql_93/data directory $PGDATA does not exist"
		exit $SMF_EXIT_ERR_CONFIG
	fi

	if [ ! -w $PGDATA ]; then
		echo "Error: postgresql_93/data directory $PGDATA is not writable by postgres"
		exit $SMF_EXIT_ERR_CONFIG
	fi

	if [ ! -d $PGDATA/base -o ! -d $PGDATA/global -o ! -f $PGDATA/PG_VERSION ]; then
		# If the directory is empty we can create the database files
		# on behalf of the user using initdb
		if [ ` + "`ls -a $PGDATA | wc -w`" + ` -le 2 ]; then
			echo "Notice: postgresql_93/data directory $PGDATA is empty"
			echo "Calling '$PGBIN/initdb -D $PGDATA' to initialize"

			$PGBIN/initdb -D $PGDATA
			if [ $? -ne 0 ]; then
				echo "Error: initdb failed"
				exit $SMF_EXIT_ERR
			fi
		else
			echo "Error: postgresql_93/data directory $PGDATA is not empty, nor is it a valid PostgreSQL data directory"
			exit $SMF_EXIT_ERR_CONFIG
		fi
	fi
}

PGBIN=` + "`getproparg postgresql_93/bin`" + `
PGDATA=` + "`getproparg postgresql_93/data`" + `
PGLOG=` + "`getproparg postgresql_93/log`" + `

if [ -z $SMF_FMRI ]; then
	echo "Error: SMF framework variables are not initialized"
	exit $SMF_EXIT_ERR
fi

if [ -z $PGDATA ]; then
	echo "Error: postgresql_93/data property not set"
	exit $SMF_EXIT_ERR_CONFIG
fi

case "$1" in
'start')
	check_data_dir
	$PGBIN/pg_ctl -D $PGDATA -l $PGDATA/$PGLOG start
	;;

'stop')
	$PGBIN/pg_ctl -D $PGDATA -m fast stop
	;;

'refresh')
	$PGBIN/pg_ctl -D $PGDATA reload
	;;

*)
	echo "Usage: $0 {start|stop|refresh}"
	exit 1
	;;

esac
exit $SMF_EXIT_OK
`
