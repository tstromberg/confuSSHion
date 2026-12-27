package pgsql

import (
	_ "embed"
	"encoding/csv"
	"strings"
)

//go:embed settings16.csv
var pg16SettingsCSV string

type catalogSetting struct {
	name, raw, formatted, source string
	settingMetadata
}

var pg16Settings = loadPG16Settings()

func loadPG16Settings() map[string]catalogSetting {
	reader := csv.NewReader(strings.NewReader(pg16SettingsCSV))
	reader.Comment = '#'
	reader.FieldsPerRecord = 9
	rows, err := reader.ReadAll()
	if err != nil {
		panic("invalid embedded PostgreSQL settings: " + err.Error())
	}
	settings := make(map[string]catalogSetting, len(rows))
	for _, row := range rows {
		settings[strings.ToLower(row[0])] = catalogSetting{
			name: row[0], raw: row[1], formatted: row[8], source: row[7],
			settingMetadata: settingMetadata{
				unit: row[2], category: row[3], description: row[4], context: row[5], kind: row[6],
			},
		}
	}
	return settings
}

type settingMetadata struct {
	unit, category, context, kind, description string
}

const (
	connectionSettings = "Connections and Authentication / Connection Settings"
	localeSettings     = "Client Connection Defaults / Locale and Formatting"
	memorySettings     = "Resource Usage / Memory"
	archiveSettings    = "Write-Ahead Log / Archiving"
)

var settingsMetadata = map[string]settingMetadata{
	"archive_command":          {"", archiveSettings, "sighup", "string", "Shell command used to archive a WAL file."},
	"archive_mode":             {"", archiveSettings, "postmaster", "enum", "Controls WAL archiving."},
	"client_encoding":          {"", localeSettings, "user", "string", "Character encoding used by the client."},
	"cluster_name":             {"", "Reporting and Logging / Process Title", "postmaster", "string", "Cluster name displayed in process titles."},
	"config_file":              {"", "File Locations", "postmaster", "string", "Location of the main configuration file."},
	"data_directory":           {"", "File Locations", "postmaster", "string", "Location of the database storage directory."},
	"dynamic_library_path":     {"", "Client Connection Defaults / Other Defaults", "superuser", "string", "Search path for dynamically loaded modules."},
	"hba_file":                 {"", "File Locations", "postmaster", "string", "Location of the host-based authentication file."},
	"listen_addresses":         {"", connectionSettings, "postmaster", "string", "Host addresses on which the server listens."},
	"log_statement":            {"", "Reporting and Logging / What to Log", "superuser", "enum", "Types of SQL statements to log."},
	"logging_collector":        {"", "Reporting and Logging / Where to Log", "postmaster", "bool", "Collects server log output into files."},
	"max_connections":          {"", connectionSettings, "postmaster", "integer", "Maximum number of concurrent connections."},
	"password_encryption":      {"", "Connections and Authentication / Authentication", "user", "enum", "Algorithm used to store new role passwords."},
	"port":                     {"", connectionSettings, "postmaster", "integer", "TCP port on which the server listens."},
	"search_path":              {"", "Client Connection Defaults / Statement Behavior", "user", "string", "Schema lookup order for unqualified names."},
	"server_encoding":          {"", "Preset Options", "internal", "string", "Character encoding used by the server."},
	"server_version":           {"", "Preset Options", "internal", "string", "PostgreSQL server version."},
	"server_version_num":       {"", "Preset Options", "internal", "integer", "PostgreSQL server version as an integer."},
	"shared_buffers":           {"8kB", memorySettings, "postmaster", "integer", "Number of shared memory buffers."},
	"shared_preload_libraries": {"", "Client Connection Defaults / Shared Library Preloading", "postmaster", "string", "Shared libraries loaded at server startup."},
	"ssl":                      {"", "Connections and Authentication / SSL", "sighup", "bool", "Enables SSL connections."},
	"timezone":                 {"", localeSettings, "user", "string", "Time zone used for timestamp display and interpretation."},
	"unix_socket_directories":  {"", connectionSettings, "postmaster", "string", "Directories where Unix-domain sockets are created."},
	"wal_level":                {"", "Write-Ahead Log / Settings", "postmaster", "enum", "Level of detail written to the WAL."},
	"work_mem":                 {"kB", memorySettings, "user", "integer", "Memory available to individual query operations."},
}
