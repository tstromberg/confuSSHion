package pgsql

import "strconv"

const firstUserTableOID = 16500

// tableStatColumns are ordered as in pg_stat_user_tables. since uses the
// server_version_num convention.
var tableStatColumns = []struct {
	name  string
	oid   uint32
	since int
}{
	{"relid", oidOID, 0},
	{"schemaname", oidName, 0},
	{"relname", oidName, 0},
	{"seq_scan", oidInt8, 0},
	{"last_seq_scan", oidTstz, 160000},
	{"seq_tup_read", oidInt8, 0},
	{"idx_scan", oidInt8, 0},
	{"last_idx_scan", oidTstz, 160000},
	{"idx_tup_fetch", oidInt8, 0},
	{"n_tup_ins", oidInt8, 0},
	{"n_tup_upd", oidInt8, 0},
	{"n_tup_del", oidInt8, 0},
	{"n_tup_hot_upd", oidInt8, 0},
	{"n_tup_newpage_upd", oidInt8, 160000},
	{"n_live_tup", oidInt8, 0},
	{"n_dead_tup", oidInt8, 0},
	{"n_mod_since_analyze", oidInt8, 90400},
	{"n_ins_since_vacuum", oidInt8, 130000},
	{"last_vacuum", oidTstz, 0},
	{"last_autovacuum", oidTstz, 0},
	{"last_analyze", oidTstz, 0},
	{"last_autoanalyze", oidTstz, 0},
	{"vacuum_count", oidInt8, 90100},
	{"autovacuum_count", oidInt8, 90100},
	{"analyze_count", oidInt8, 90100},
	{"autoanalyze_count", oidInt8, 90100},
	{"total_vacuum_time", oidFloat8, 180000},
	{"total_autovacuum_time", oidFloat8, 180000},
	{"total_analyze_time", oidFloat8, 180000},
	{"total_autoanalyze_time", oidFloat8, 180000},
}

// catalogUserTableStats uses the same names and relation IDs as pg_class.
// The simulator models live rows but does not collect cumulative activity.
func (s *session) catalogUserTableStats(tables map[string]*table, names []string) *table {
	view := &table{name: "pg_stat_user_tables"}
	version := s.in.versionNum()
	for _, stat := range tableStatColumns {
		if version >= stat.since {
			view.cols = append(view.cols, column{name: stat.name, oid: stat.oid})
		}
	}
	zero := new("0")
	for i, name := range names {
		row := make([]*string, len(view.cols))
		for j, col := range view.cols {
			switch col.name {
			case "relid":
				row[j] = new(strconv.Itoa(firstUserTableOID + i))
			case "schemaname":
				row[j] = new("public")
			case "relname":
				row[j] = new(name)
			case "n_live_tup":
				row[j] = new(strconv.Itoa(len(tables[name].rows)))
			case "idx_scan", "idx_tup_fetch":
				// With no modeled indexes, PostgreSQL returns NULL.
			default:
				if col.oid != oidTstz {
					row[j] = zero
				}
			}
		}
		view.rows = append(view.rows, row)
	}
	return view
}
