package db

import (
	"context"
	"database/sql"
	"fmt"
)

// OpenReadOnly opens an existing database without migrations, database creation,
// permission changes or a writable connection. Operational readers must not
// reuse application startup, which also repairs runs and refreshes data.
func OpenReadOnly(ctx context.Context, path string) (*DB, error) {
	r, err := sql.Open("sqlite", dsn(path, []string{"busy_timeout(5000)", "query_only(ON)", "temp_store(MEMORY)"}, false)+"&mode=ro")
	if err != nil {
		return nil, fmt.Errorf("open read-only database: %w", err)
	}
	r.SetMaxOpenConns(4)
	if err := r.PingContext(ctx); err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("open read-only database: %w", err)
	}
	// Both handles are read-only so accidentally calling Store.Write fails
	// explicitly rather than acquiring a writer or dereferencing a nil handle.
	return &DB{R: r, W: r}, nil
}
