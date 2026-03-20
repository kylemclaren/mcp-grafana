//go:build unit

package tools

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateReadOnlySQL(t *testing.T) {
	// --- Allowed queries ---
	allowed := []struct {
		name  string
		query string
	}{
		{"simple select", "SELECT * FROM machines"},
		{"select with where", "SELECT count(*) FROM volumes WHERE name = 'openclaw_data'"},
		{"select with join", "SELECT m.id, v.name FROM machines m JOIN volumes v ON m.id = v.machine_id"},
		{"CTE select", "WITH recent AS (SELECT * FROM machines WHERE created_at > now() - interval '1 hour') SELECT * FROM recent"},
		{"explain", "EXPLAIN SELECT * FROM machines"},
		{"explain analyze select", "EXPLAIN ANALYZE SELECT * FROM machines"},
		{"show", "SHOW server_version"},
		{"describe", "DESCRIBE machines"},
		{"select with subquery", "SELECT * FROM machines WHERE id IN (SELECT machine_id FROM volumes)"},
		{"case insensitive SELECT", "select * from machines"},
		{"mixed case", "Select * From machines"},
		{"trailing semicolon", "SELECT 1;"},
		{"multiple trailing semicolons", "SELECT 1;;;"},
		{"leading whitespace", "   SELECT 1"},
		{"keyword in string literal", "SELECT * FROM machines WHERE status = 'DELETE'"},
		{"keyword in single-quoted value", "SELECT * FROM logs WHERE action = 'INSERT'"},
		{"keyword in double-quoted identifier", `SELECT "drop_count" FROM metrics`},
		{"keyword in line comment", "SELECT * FROM machines -- DROP TABLE machines"},
		{"keyword in block comment", "SELECT * FROM machines /* INSERT INTO foo */"},
		{"column name contains keyword prefix", "SELECT updated_at, created_at FROM machines"},
		{"table name contains keyword prefix", "SELECT * FROM update_log"},
		{"VALUES keyword", "VALUES (1, 2, 3)"},
		{"TABLE keyword", "TABLE machines"},
		{"escaped quotes in string", "SELECT * FROM t WHERE name = 'it''s a DELETE'"},
	}

	for _, tt := range allowed {
		t.Run("allow: "+tt.name, func(t *testing.T) {
			err := validateReadOnlySQL(tt.query)
			assert.NoError(t, err, "query should be allowed: %s", tt.query)
		})
	}

	// --- Blocked queries ---
	blocked := []struct {
		name        string
		query       string
		errContains string
	}{
		{"empty query", "", "empty query"},
		{"whitespace only", "   ", "empty query"},
		{"INSERT", "INSERT INTO machines (id) VALUES (1)", "only read-only queries"},
		{"UPDATE", "UPDATE machines SET status = 'running'", "only read-only queries"},
		{"DELETE", "DELETE FROM machines WHERE id = 1", "only read-only queries"},
		{"DROP TABLE", "DROP TABLE machines", "only read-only queries"},
		{"ALTER TABLE", "ALTER TABLE machines ADD COLUMN foo TEXT", "only read-only queries"},
		{"CREATE TABLE", "CREATE TABLE foo (id INT)", "only read-only queries"},
		{"TRUNCATE", "TRUNCATE machines", "only read-only queries"},
		{"GRANT", "GRANT SELECT ON machines TO readonly", "only read-only queries"},
		{"REVOKE", "REVOKE SELECT ON machines FROM readonly", "only read-only queries"},
		{"COPY", "COPY machines TO '/tmp/out.csv'", "only read-only queries"},
		{"case insensitive DML", "insert into machines (id) values (1)", "only read-only queries"},
		{"multiple statements", "SELECT 1; DROP TABLE machines", "multiple SQL statements"},
		{"multiple statements with DML", "SELECT 1; DELETE FROM machines", "multiple SQL statements"},
		{"writable CTE with DELETE", "WITH deleted AS (DELETE FROM machines RETURNING *) SELECT * FROM deleted", "disallowed keyword: DELETE"},
		{"writable CTE with INSERT", "WITH ins AS (INSERT INTO machines (id) VALUES (1) RETURNING *) SELECT * FROM ins", "disallowed keyword: INSERT"},
		{"writable CTE with UPDATE", "WITH upd AS (UPDATE machines SET status = 'off' RETURNING *) SELECT * FROM upd", "disallowed keyword: UPDATE"},
		{"SELECT INTO", "SELECT * INTO new_table FROM machines", "disallowed keyword: INTO"},
		{"RENAME", "RENAME TABLE machines TO old_machines", "only read-only queries"},
	}

	for _, tt := range blocked {
		t.Run("block: "+tt.name, func(t *testing.T) {
			err := validateReadOnlySQL(tt.query)
			require.Error(t, err, "query should be blocked: %s", tt.query)
			assert.Contains(t, err.Error(), tt.errContains)
		})
	}
}

func TestSanitizeSQLForValidation(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		contains string
		excludes string
	}{
		{
			name:     "strips single-quoted strings",
			input:    "SELECT * FROM t WHERE name = 'DELETE FROM foo'",
			excludes: "DELETE FROM foo",
		},
		{
			name:     "strips double-quoted identifiers",
			input:    `SELECT "DROP" FROM t`,
			excludes: "DROP",
		},
		{
			name:     "strips line comments",
			input:    "SELECT 1 -- DROP TABLE foo",
			excludes: "DROP TABLE",
		},
		{
			name:     "strips block comments",
			input:    "SELECT /* INSERT INTO bar */ 1",
			excludes: "INSERT INTO",
		},
		{
			name:     "handles escaped single quotes",
			input:    "SELECT * FROM t WHERE name = 'it''s a DROP'",
			excludes: "DROP",
		},
		{
			name:     "preserves real keywords",
			input:    "SELECT * FROM machines",
			contains: "SELECT",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := sanitizeSQLForValidation(tt.input)
			if tt.contains != "" {
				assert.Contains(t, result, tt.contains)
			}
			if tt.excludes != "" {
				assert.NotContains(t, result, tt.excludes)
			}
		})
	}
}

func TestEnforceSQLLimit(t *testing.T) {
	tests := []struct {
		name     string
		query    string
		maxRows  int
		expected string
	}{
		{
			name:     "no limit clause - append default",
			query:    "SELECT * FROM machines",
			maxRows:  0,
			expected: "SELECT * FROM machines LIMIT 500",
		},
		{
			name:     "no limit clause - append custom",
			query:    "SELECT * FROM machines",
			maxRows:  100,
			expected: "SELECT * FROM machines LIMIT 100",
		},
		{
			name:     "maxRows exceeds max - cap at max",
			query:    "SELECT * FROM machines",
			maxRows:  10000,
			expected: "SELECT * FROM machines LIMIT 5000",
		},
		{
			name:     "existing limit below maxRows - unchanged",
			query:    "SELECT * FROM machines LIMIT 50",
			maxRows:  500,
			expected: "SELECT * FROM machines LIMIT 50",
		},
		{
			name:     "existing limit exceeds maxRows - capped",
			query:    "SELECT * FROM machines LIMIT 10000",
			maxRows:  500,
			expected: "SELECT * FROM machines LIMIT 500",
		},
		{
			name:     "query with trailing semicolon",
			query:    "SELECT * FROM machines;",
			maxRows:  500,
			expected: "SELECT * FROM machines LIMIT 500",
		},
		{
			name:     "query with whitespace",
			query:    "  SELECT * FROM machines  ",
			maxRows:  500,
			expected: "SELECT * FROM machines LIMIT 500",
		},
		{
			name:     "case insensitive LIMIT detection",
			query:    "SELECT * FROM machines limit 50",
			maxRows:  500,
			expected: "SELECT * FROM machines limit 50",
		},
		{
			name:     "negative maxRows uses default",
			query:    "SELECT * FROM machines",
			maxRows:  -1,
			expected: "SELECT * FROM machines LIMIT 500",
		},
		{
			name:     "query with WHERE clause",
			query:    "SELECT count(*) FROM volumes WHERE name = 'openclaw_data'",
			maxRows:  500,
			expected: "SELECT count(*) FROM volumes WHERE name = 'openclaw_data' LIMIT 500",
		},
		{
			name:     "query with ORDER BY and existing LIMIT",
			query:    "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = 'public' ORDER BY tablename LIMIT 20",
			maxRows:  500,
			expected: "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = 'public' ORDER BY tablename LIMIT 20",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := enforceSQLLimit(tt.query, tt.maxRows)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestSQLQueryParams_Structure(t *testing.T) {
	params := SQLQueryParams{
		DatasourceUID: "a4a937d9-8c75-4472-a63b-aa968dbb7634",
		Query:         "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = 'public' LIMIT 20",
		MaxRows:       500,
	}

	assert.Equal(t, "a4a937d9-8c75-4472-a63b-aa968dbb7634", params.DatasourceUID)
	assert.Equal(t, "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = 'public' LIMIT 20", params.Query)
	assert.Equal(t, 500, params.MaxRows)
}

func TestSQLQueryResult_Structure(t *testing.T) {
	result := SQLQueryResult{
		Columns: []string{"tablename"},
		Rows: []map[string]interface{}{
			{"tablename": "machines"},
			{"tablename": "volumes"},
			{"tablename": "apps"},
		},
		RowCount: 3,
	}

	assert.Len(t, result.Columns, 1)
	assert.Len(t, result.Rows, 3)
	assert.Equal(t, 3, result.RowCount)
	assert.Equal(t, "machines", result.Rows[0]["tablename"])
}

func TestSQLQueryResult_Empty(t *testing.T) {
	result := SQLQueryResult{
		Columns:  []string{},
		Rows:     []map[string]interface{}{},
		RowCount: 0,
	}

	assert.Empty(t, result.Columns)
	assert.Empty(t, result.Rows)
	assert.Equal(t, 0, result.RowCount)
}
