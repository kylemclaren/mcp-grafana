package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	mcpgrafana "github.com/grafana/mcp-grafana"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

const (
	// DefaultSQLMaxRows is the default number of rows to return if not specified
	DefaultSQLMaxRows = 500

	// MaxSQLMaxRows is the maximum number of rows that can be requested
	MaxSQLMaxRows = 5000
)

var (
	// sqlStringLiteralRe matches single-quoted SQL strings, handling escaped quotes ('')
	sqlStringLiteralRe = regexp.MustCompile(`'(?:[^']|'')*'`)

	// sqlDoubleQuotedRe matches double-quoted SQL identifiers
	sqlDoubleQuotedRe = regexp.MustCompile(`"(?:[^"]|"")*"`)

	// sqlBlockCommentRe matches block comments /* ... */
	sqlBlockCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)

	// sqlLineCommentRe matches line comments -- ...
	sqlLineCommentRe = regexp.MustCompile(`--[^\n]*`)

	// sqlDangerousKeywordRe matches SQL keywords that indicate non-read-only operations.
	// Covers DML (INSERT, UPDATE, DELETE), DDL (CREATE, ALTER, DROP, TRUNCATE, RENAME),
	// DCL (GRANT, REVOKE), data movement (COPY), and SELECT INTO (table creation).
	sqlDangerousKeywordRe = regexp.MustCompile(`(?i)\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|GRANT|REVOKE|COPY|RENAME|INTO)\b`)
)

// SQLQueryParams defines the parameters for querying a SQL datasource.
type SQLQueryParams struct {
	DatasourceUID string `json:"datasourceUid" jsonschema:"required,description=The UID of the SQL datasource to query (e.g. PostgreSQL\\, MySQL\\, MSSQL). Use list_datasources to find available datasource UIDs."`
	Query         string `json:"query" jsonschema:"required,description=Raw SQL query to execute against the datasource."`
	MaxRows       int    `json:"maxRows,omitempty" jsonschema:"default=500,description=Maximum number of rows to return. Default: 500\\, Max: 5000. If the query doesn't contain a LIMIT clause\\, one will be appended."`
}

// SQLQueryResult represents the result of a SQL query.
type SQLQueryResult struct {
	Columns  []string                 `json:"columns"`
	Rows     []map[string]interface{} `json:"rows"`
	RowCount int                      `json:"rowCount"`
}

// sqlQueryResponse represents the raw API response from Grafana's /api/ds/query for SQL datasources.
type sqlQueryResponse struct {
	Results map[string]struct {
		Status int `json:"status,omitempty"`
		Frames []struct {
			Schema struct {
				Fields []struct {
					Name string `json:"name"`
					Type string `json:"type"`
				} `json:"fields"`
			} `json:"schema"`
			Data struct {
				Values [][]interface{} `json:"values"`
			} `json:"data"`
		} `json:"frames,omitempty"`
		Error string `json:"error,omitempty"`
	} `json:"results"`
}

// sqlClient handles communication with Grafana's SQL datasource query API.
type sqlClient struct {
	httpClient *http.Client
	baseURL    string
}

// newSQLClient creates a new SQL client for the given datasource.
func newSQLClient(ctx context.Context, uid string) (*sqlClient, error) {
	// Verify the datasource exists
	_, err := getDatasourceByUID(ctx, GetDatasourceByUIDParams{UID: uid})
	if err != nil {
		return nil, err
	}

	cfg := mcpgrafana.GrafanaConfigFromContext(ctx)
	baseURL := strings.TrimRight(cfg.URL, "/")

	transport, err := mcpgrafana.BuildTransport(&cfg, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create transport: %w", err)
	}
	transport = NewAuthRoundTripper(transport, cfg.AccessToken, cfg.IDToken, cfg.APIKey, cfg.BasicAuth)
	transport = mcpgrafana.NewOrgIDRoundTripper(transport, cfg.OrgID)

	client := &http.Client{
		Transport: mcpgrafana.NewUserAgentTransport(transport),
	}

	return &sqlClient{
		httpClient: client,
		baseURL:    baseURL,
	}, nil
}

// query executes a SQL query via Grafana's /api/ds/query endpoint.
func (c *sqlClient) query(ctx context.Context, datasourceUID, rawSQL string) (*sqlQueryResponse, error) {
	payload := map[string]interface{}{
		"queries": []map[string]interface{}{
			{
				"refId":      "A",
				"datasource": map[string]string{"uid": datasourceUID},
				"rawSql":     rawSQL,
				"format":     "table",
			},
		},
		"from": "now-1h",
		"to":   "now",
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling query payload: %w", err)
	}

	url := c.baseURL + "/api/ds/query"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("executing request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("SQL query returned status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	body := io.LimitReader(resp.Body, 1024*1024*48) // 48MB limit
	bodyBytes, err := io.ReadAll(body)
	if err != nil {
		return nil, fmt.Errorf("reading response body: %w", err)
	}

	var queryResp sqlQueryResponse
	if err := json.Unmarshal(bodyBytes, &queryResp); err != nil {
		return nil, fmt.Errorf("unmarshaling response: %w", err)
	}

	return &queryResp, nil
}

// sanitizeSQLForValidation strips comments, string literals, and quoted identifiers
// from a SQL query so that keyword detection doesn't produce false positives on
// values like WHERE status = 'DELETE' or column names like "drop_count".
func sanitizeSQLForValidation(query string) string {
	s := sqlBlockCommentRe.ReplaceAllString(query, " ")
	s = sqlLineCommentRe.ReplaceAllString(s, " ")
	s = sqlStringLiteralRe.ReplaceAllString(s, "''")
	s = sqlDoubleQuotedRe.ReplaceAllString(s, `""`)
	return s
}

// validateReadOnlySQL checks that the query is a read-only SQL statement.
// It rejects DML, DDL, DCL, multiple statements, and empty queries.
func validateReadOnlySQL(query string) error {
	normalized := strings.TrimSpace(query)
	if normalized == "" {
		return fmt.Errorf("empty query")
	}

	// Strip trailing semicolons and whitespace
	normalized = strings.TrimRight(normalized, "; \t\n\r")

	// Sanitize to avoid false positives from keywords inside strings/comments/identifiers
	sanitized := sanitizeSQLForValidation(normalized)

	// Block multiple statements
	if strings.Contains(sanitized, ";") {
		return fmt.Errorf("multiple SQL statements are not allowed")
	}

	// Validate the first keyword is read-only
	fields := strings.Fields(sanitized)
	if len(fields) == 0 {
		return fmt.Errorf("empty query")
	}

	firstWord := strings.ToUpper(fields[0])
	switch firstWord {
	case "SELECT", "WITH", "EXPLAIN", "SHOW", "DESCRIBE", "VALUES", "TABLE":
		// allowed read-only statements
	default:
		return fmt.Errorf("only read-only queries are allowed (SELECT, WITH, EXPLAIN, SHOW, DESCRIBE); got %s", firstWord)
	}

	// Check for dangerous keywords anywhere in the sanitized query.
	// This catches writable CTEs like WITH x AS (DELETE FROM ...) SELECT ...
	if match := sqlDangerousKeywordRe.FindString(sanitized); match != "" {
		return fmt.Errorf("query contains disallowed keyword: %s", strings.ToUpper(match))
	}

	return nil
}

// enforceSQLLimit ensures the query has a LIMIT clause within the allowed maximum.
func enforceSQLLimit(query string, maxRows int) string {
	limit := maxRows
	if limit <= 0 {
		limit = DefaultSQLMaxRows
	}
	if limit > MaxSQLMaxRows {
		limit = MaxSQLMaxRows
	}

	// Check if query already has a LIMIT clause
	limitRe := regexp.MustCompile(`(?i)\bLIMIT\s+\d+`)
	if limitRe.MatchString(query) {
		// Cap existing limit if it exceeds the maximum
		query = limitRe.ReplaceAllStringFunc(query, func(match string) string {
			numRe := regexp.MustCompile(`\d+`)
			numStr := numRe.FindString(match)
			existingLimit, _ := strconv.Atoi(numStr)
			if existingLimit > limit {
				return fmt.Sprintf("LIMIT %d", limit)
			}
			return match
		})
		return query
	}

	// Append LIMIT clause
	query = strings.TrimSpace(query)
	query = strings.TrimSuffix(query, ";")
	return fmt.Sprintf("%s LIMIT %d", query, limit)
}

// querySQL executes a SQL query against a Grafana SQL datasource.
func querySQL(ctx context.Context, args SQLQueryParams) (*SQLQueryResult, error) {
	if err := validateReadOnlySQL(args.Query); err != nil {
		return nil, fmt.Errorf("query validation failed: %w", err)
	}

	client, err := newSQLClient(ctx, args.DatasourceUID)
	if err != nil {
		return nil, fmt.Errorf("creating SQL client: %w", err)
	}

	processedQuery := enforceSQLLimit(args.Query, args.MaxRows)

	resp, err := client.query(ctx, args.DatasourceUID, processedQuery)
	if err != nil {
		return nil, err
	}

	result := &SQLQueryResult{
		Columns: []string{},
		Rows:    []map[string]interface{}{},
	}

	for refID, r := range resp.Results {
		if r.Error != "" {
			return nil, fmt.Errorf("query error (refId=%s): %s", refID, r.Error)
		}

		for _, frame := range r.Frames {
			columns := make([]string, len(frame.Schema.Fields))
			for i, field := range frame.Schema.Fields {
				columns[i] = field.Name
			}
			result.Columns = columns

			if len(frame.Data.Values) == 0 {
				continue
			}

			rowCount := len(frame.Data.Values[0])
			for i := 0; i < rowCount; i++ {
				row := make(map[string]interface{})
				for colIdx, colName := range columns {
					if colIdx < len(frame.Data.Values) && i < len(frame.Data.Values[colIdx]) {
						row[colName] = frame.Data.Values[colIdx][i]
					}
				}
				result.Rows = append(result.Rows, row)
			}
		}
	}

	result.RowCount = len(result.Rows)

	return result, nil
}

// QuerySQL is a tool for executing SQL queries against Grafana SQL datasources.
var QuerySQL = mcpgrafana.MustTool(
	"query_sql",
	"Execute a read-only SQL query against a SQL datasource (PostgreSQL\\, MySQL\\, MSSQL\\, etc.) via Grafana. Only SELECT\\, WITH\\, EXPLAIN\\, SHOW\\, and DESCRIBE queries are allowed. Returns tabular results with columns and rows. Use list_datasources to find available SQL datasource UIDs first.",
	querySQL,
	mcp.WithTitleAnnotation("Query SQL datasource"),
	mcp.WithIdempotentHintAnnotation(true),
	mcp.WithReadOnlyHintAnnotation(true),
)

// AddSQLTools registers all SQL tools with the MCP server.
func AddSQLTools(s *server.MCPServer) {
	QuerySQL.Register(s)
}
