package os400

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// column is a database field: its name, SQL type as Db2 for i reports it,
// and its width in the record and in db2's column output.
type column struct {
	Name    string
	Type    string // CHAR, DECIMAL, DATE, INTEGER, TIMESTAMP, VARCHAR
	Len     int
	Scale   int
	Numeric bool
}

// table is a physical file (SQL table) and its rows.
type table struct {
	Schema string
	Name   string
	Text   string
	Cols   []column
	Rows   [][]string
}

// width is how wide db2 prints a column: the wider of its name and data.
func (c column) width() int {
	w := c.Len
	switch c.Type {
	case "DECIMAL":
		w = c.Len + 2
	case "DATE":
		w = 10
	case "TIMESTAMP":
		w = 26
	case "INTEGER":
		w = 11
	case "BIGINT":
		w = 20
	default:
	}
	return max(w, len(c.Name))
}

// record renders a row as the fixed-length record cat reads from a member.
func (t *table) record(row []string) string {
	var b strings.Builder
	for i, c := range t.Cols {
		v := row[i]
		w := c.Len
		switch c.Type {
		case "DECIMAL":
			w = c.Len + 1
			fmt.Fprintf(&b, "%*s", w, v)
		case "DATE":
			b.WriteString(v)
		default:
			fmt.Fprintf(&b, "%-*s", w, v)
		}
	}
	return b.String()
}

// member returns the member's content as cat reads it through the IFS.
func (t *table) member() string {
	var b strings.Builder
	for _, r := range t.Rows {
		b.WriteString(t.record(r))
		b.WriteByte('\n')
	}
	return b.String()
}

// erpTables returns the ERP's data files with rows dated relative to now.
func erpTables(now time.Time) []*table {
	customers := [][]string{
		{"C0010042", "Badger State Fabrication LLC", "Milwaukee", "WI", "250000.00", "N30"},
		{"C0010057", "Lakeshore Marine Supply", "Muskegon", "MI", "75000.00", "N30"},
		{"C0010113", "Prairie Ag Equipment Co", "Peoria", "IL", "180000.00", "N45"},
		{"C0010120", "Tri-County Electric Coop", "Fort Wayne", "IN", "60000.00", "N30"},
		{"C0010288", "Northwoods Timber Products", "Duluth", "MN", "120000.00", "2N10"},
		{"C0010301", "Cuyahoga Industrial Repair", "Cleveland", "OH", "90000.00", "N30"},
		{"C0010355", "Hawkeye Conveyor Systems", "Cedar Rapids", "IA", "300000.00", "N60"},
		{"C0010412", "Fox Valley Packaging Inc", "Appleton", "WI", "45000.00", "COD"},
	}
	items := [][]string{
		{"HXB-0500-13-2Z", "HEX BOLT GR5 1/2-13 X 2 ZINC", "BX", "38.40"},
		{"HXN-0500-13-Z", "HEX NUT GR5 1/2-13 ZINC", "BX", "12.95"},
		{"FW-0500-USS-Z", "FLAT WASHER 1/2 USS ZINC", "BX", "9.80"},
		{"SHCS-M10-40-B", "SOCKET HEAD CAP SCREW M10X40 BLK", "BX", "41.25"},
		{"BRG-6205-2RS", "BALL BEARING 6205-2RS SEALED", "EA", "7.85"},
		{"VB-A42", "V-BELT A42 CLASSICAL", "EA", "14.60"},
		{"CHN-40-10FT", "ROLLER CHAIN #40 10FT", "EA", "36.90"},
		{"HYD-HOSE-08-R2", "HYD HOSE 1/2 SAE100R2 PER FT", "FT", "4.15"},
		{"GLV-NIT-L", "NITRILE GLOVES 8MIL LARGE", "CS", "62.00"},
		{"ABR-4.5-60", "FLAP DISC 4-1/2 60 GRIT", "EA", "5.40"},
	}
	price := map[string]float64{}
	for _, it := range items {
		price[it[0]], _ = strconv.ParseFloat(it[3], 64) //nolint:errcheck // constant table
	}
	statuses := []string{"O", "A", "A", "S", "S", "S", "I", "B"}
	var hdr, dtl [][]string
	for i := range 24 {
		ord := 4810200 + i*7
		cust := customers[(i*5)%len(customers)][0]
		date := now.AddDate(0, 0, -(23 - i)).Format("2006-01-02")
		stat := statuses[i%len(statuses)]
		if i >= 20 {
			stat = "O"
		}
		var total float64
		lines := 1 + i%4
		for l := range lines {
			it := items[(i*3+l*7)%len(items)]
			qty := 5 + (i*11+l*13)%60
			back := 0
			lstat := "A"
			switch stat {
			case "S", "I":
				lstat = "S"
			case "B":
				if l == 0 {
					back, lstat = qty/2, "B"
				}
			case "O":
				lstat = "O"
			default:
			}
			total += float64(qty) * price[it[0]]
			dtl = append(dtl, []string{
				strconv.Itoa(ord), strconv.Itoa(l + 1), it[0], "0" + strconv.Itoa(10+10*(i%2)),
				strconv.Itoa(qty), strconv.Itoa(back), it[3], lstat,
			})
		}
		hdr = append(hdr, []string{
			strconv.Itoa(ord), cust, date, stat, strconv.FormatFloat(total, 'f', 2, 64),
			"0" + strconv.Itoa(10+10*(i%2)), fmt.Sprintf("PO-%d", 77310+i*13),
		})
	}
	return []*table{
		{
			Schema: "ERPDTA", Name: "ORDHDR", Text: "Order header",
			Cols: []column{
				{Name: "OHORD", Type: "DECIMAL", Len: 9, Numeric: true},
				{Name: "OHCUST", Type: "CHAR", Len: 8},
				{Name: "OHDATE", Type: "DATE", Len: 10},
				{Name: "OHSTAT", Type: "CHAR", Len: 1},
				{Name: "OHTOTL", Type: "DECIMAL", Len: 11, Scale: 2, Numeric: true},
				{Name: "OHWHS", Type: "CHAR", Len: 3},
				{Name: "OHPO", Type: "CHAR", Len: 20},
			},
			Rows: hdr,
		},
		{
			Schema: "ERPDTA", Name: "ORDDTL", Text: "Order detail",
			Cols: []column{
				{Name: "ODORD", Type: "DECIMAL", Len: 9, Numeric: true},
				{Name: "ODLINE", Type: "DECIMAL", Len: 3, Numeric: true},
				{Name: "ODITEM", Type: "CHAR", Len: 15},
				{Name: "ODWHS", Type: "CHAR", Len: 3},
				{Name: "ODQTY", Type: "DECIMAL", Len: 7, Numeric: true},
				{Name: "ODBACK", Type: "DECIMAL", Len: 7, Numeric: true},
				{Name: "ODPRICE", Type: "DECIMAL", Len: 9, Scale: 2, Numeric: true},
				{Name: "ODSTAT", Type: "CHAR", Len: 1},
			},
			Rows: dtl,
		},
		{
			Schema: "ERPDTA", Name: "CUSMST", Text: "Customer master",
			Cols: []column{
				{Name: "CMCUST", Type: "CHAR", Len: 8},
				{Name: "CMNAME", Type: "CHAR", Len: 35},
				{Name: "CMCITY", Type: "CHAR", Len: 20},
				{Name: "CMST", Type: "CHAR", Len: 2},
				{Name: "CMCRLM", Type: "DECIMAL", Len: 11, Scale: 2, Numeric: true},
				{Name: "CMTERMS", Type: "CHAR", Len: 4},
			},
			Rows: customers,
		},
		{
			Schema: "ERPDTA", Name: "ITMMST", Text: "Item master",
			Cols: []column{
				{Name: "IMITEM", Type: "CHAR", Len: 15},
				{Name: "IMDESC", Type: "CHAR", Len: 40},
				{Name: "IMUOM", Type: "CHAR", Len: 2},
				{Name: "IMPRICE", Type: "DECIMAL", Len: 9, Scale: 2, Numeric: true},
			},
			Rows: items,
		},
	}
}

// ddsSource returns the DDS source of a physical file, each entry in the
// columns of an A-specification: name type in 17, name in 19-28, length in
// 30-34, data type in 35, decimals in 36-37, and keywords from 45.
func ddsSource(t *table, key string) string {
	var b strings.Builder
	spec := func(nameType, name, attrs, keyword string) {
		line := fmt.Sprintf("     A%10s%1s %-10s %-8s%7s%s", "", nameType, name, attrs, "", keyword)
		b.WriteString(strings.TrimRight(line, " ") + "\n")
	}
	fmt.Fprintf(&b, "     A*  %s - %s\n", t.Name, strings.ToUpper(t.Text))
	spec("", "", "", "UNIQUE")
	spec("R", t.Name+"R", "", "TEXT('"+t.Text+"')")
	for _, c := range t.Cols {
		length, typ, dec := strconv.Itoa(c.Len), "A", ""
		switch c.Type {
		case "DECIMAL":
			typ, dec = "P", strconv.Itoa(c.Scale)
		case "DATE":
			length, typ = "", "L"
		default:
		}
		spec("", c.Name, fmt.Sprintf("%5s%s%2s", length, typ, dec), "")
	}
	spec("K", key, "", "")
	return b.String()
}
