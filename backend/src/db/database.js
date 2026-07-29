/**
 * Database initialization and connection
 * Uses sql.js (WASM-based SQLite) for cross-platform compatibility
 */
const path = require('path');
const fs = require('fs');
const initSqlJs = require('sql.js');

// Compatibility wrapper to provide better-sqlite3-like API over sql.js
class DbWrapper {
  constructor(db) {
    this._db = db;
  }

  /**
   * Prepare and execute a SQL statement
   * Supports both: .run([p1, p2]) and .run(p1, p2)
   */
  prepare(sql) {
    const db = this._db;
    // Helper to normalize variadic/array arguments
    const toArray = (first, second) => {
      if (second !== undefined) return Array.from(arguments);
      if (Array.isArray(first)) return first;
      if (first !== undefined && first !== null) return [first];
      return [];
    };
    return {
      get(...params) {
        try {
          const arr = toArray(...params);
          const stmt = db.prepare(sql);
          if (arr.length > 0) stmt.bind(arr);
          if (stmt.step()) {
            const result = stmt.getAsObject();
            stmt.free();
            return result;
          }
          stmt.free();
          return undefined;
        } catch (e) {
          throw new Error(`SQL error: ${e.message}`);
        }
      },
      all(...params) {
        try {
          const arr = toArray(...params);
          const results = [];
          const stmt = db.prepare(sql);
          if (arr.length > 0) stmt.bind(arr);
          while (stmt.step()) {
            results.push(stmt.getAsObject());
          }
          stmt.free();
          return results;
        } catch (e) {
          throw new Error(`SQL error: ${e.message}`);
        }
      },
      run(...params) {
        try {
          const arr = toArray(...params);
          db.run(sql, arr.length > 0 ? arr : undefined);
          return { changes: db.getRowsModified(), lastInsertRowid: 0 };
        } catch (e) {
          throw new Error(`SQL error: ${e.message}`);
        }
      }
    };
  }

  /**
   * Execute SQL directly (for DDL, multiple statements)
   */
  exec(sql) {
    try {
      this._db.run(sql);
    } catch (e) {
      throw new Error(`SQL exec error: ${e.message}`);
    }
  }

  /**
   * Run an SQL statement directly (INSERT/UPDATE/DELETE)
   * Supports: .run(sql, [p1, p2]) and .run(sql, p1, p2)
   */
  run(sql, ...params) {
    try {
      const arr = params.length === 1 && Array.isArray(params[0]) ? params[0]
        : params.length > 0 ? params
        : undefined;
      this._db.run(sql, arr || undefined);
      return { changes: this._db.getRowsModified(), lastInsertRowid: 0 };
    } catch (e) {
      throw new Error(`SQL error: ${e.message}`);
    }
  }

  /**
   * Get a single row (equivalent to prepare(sql).get())
   */
  get(sql, ...params) {
    return this.prepare(sql).get(...params);
  }
}

let dbInstance = null;

async function initDb(dbPath) {
  const finalPath = dbPath || path.join(__dirname, '..', '..', 'data', 'secbox.db');
  const SQL = await initSqlJs();

  let db;
  if (!dbPath && fs.existsSync(finalPath)) {
    // Load existing database
    const buffer = fs.readFileSync(finalPath);
    db = new SQL.Database(buffer);
  } else {
    db = new SQL.Database();
  }

  const wrapped = new DbWrapper(db);

  // Enable WAL mode and foreign keys
  wrapped.exec('PRAGMA foreign_keys = ON');

  // Create tables
  wrapped.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      email TEXT,
      role TEXT DEFAULT 'user',
      credit_card TEXT,
      api_key TEXT,
      is_admin INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      product TEXT NOT NULL,
      amount REAL NOT NULL,
      status TEXT DEFAULT 'pending',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS comments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL,
      text TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS products (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT,
      price REAL NOT NULL,
      category TEXT
    );

    CREATE TABLE IF NOT EXISTS audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      action TEXT,
      details TEXT,
      ip_address TEXT,
      timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS secrets_config (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      key TEXT UNIQUE NOT NULL,
      value TEXT NOT NULL,
      description TEXT
    );
  `);

  // Persist the database to disk on changes
  const persist = () => {
    try {
      const dir = path.dirname(finalPath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      const data = db.export();
      const buffer = Buffer.from(data);
      fs.writeFileSync(finalPath, buffer);
    } catch (e) {
      console.error('[DB] Persist error:', e.message);
    }
  };

  // Auto-persist periodically
  setInterval(persist, 5000);

  // Patch run to auto-persist
  const originalRun = wrapped.run.bind(wrapped);
  wrapped.run = function(sql, ...params) {
    const result = originalRun(sql, ...params);
    persist();
    return result;
  };

  const originalExec = wrapped.exec.bind(wrapped);
  wrapped.exec = function(sql) {
    const result = originalExec(sql);
    persist();
    return result;
  };

  // Patch prepare().run to auto-persist
  const originalPrepare = wrapped.prepare.bind(wrapped);
  wrapped.prepare = function(sql) {
    const stmt = originalPrepare(sql);
    const originalStmtRun = stmt.run.bind(stmt);
    stmt.run = function(...params) {
      const result = originalStmtRun(...params);
      persist();
      return result;
    };
    return stmt;
  };

  dbInstance = wrapped;
  return wrapped;
}

function getDb() {
  return dbInstance;
}

module.exports = { initDb, getDb };
