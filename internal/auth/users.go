package auth

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

type User struct {
	ID          string   `json:"id"`
	Username    string   `json:"username"`
	Password    string   `json:"password"` // bcrypt hash
	Role        string   `json:"role"`     // "admin" or "user"
	Zones       []string `json:"zones"`    // zones this user can manage (user role only)
	CreatedAt   string   `json:"created_at"`
	UpdatedAt   string   `json:"updated_at"`
	TOTPSecret  string   `json:"totp_secret,omitempty"`
	TOTPEnabled bool     `json:"totp_enabled"`
}

type UserStore struct {
	db *sql.DB
}

func NewUserStore(dataDir string) (*UserStore, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}

	dbPath := filepath.Join(dataDir, "users.db")
	applyPendingRestore(dbPath)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}

	// Enable WAL mode for better concurrency
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, err
	}

	// Create table
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		username TEXT UNIQUE NOT NULL,
		password TEXT NOT NULL,
		role TEXT NOT NULL DEFAULT 'user',
		zones TEXT DEFAULT '[]',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	)`); err != nil {
		db.Close()
		return nil, err
	}

	// Migrations: add columns if they do not exist yet (errors = already there).
	db.Exec("ALTER TABLE users ADD COLUMN totp_secret TEXT DEFAULT ''")
	db.Exec("ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0")
	db.Exec("ALTER TABLE users ADD COLUMN token_epoch INTEGER DEFAULT 0")
	// The pure-Go SQLite driver is safe for concurrent use, but serialising
	// writers avoids SQLITE_BUSY errors under WAL.
	db.SetMaxOpenConns(1)
	db.Exec("PRAGMA busy_timeout=5000")

	s := &UserStore{db: db}

	// Migrate from JSON if exists
	jsonPath := filepath.Join(dataDir, "users.json")
	if _, err := os.Stat(jsonPath); err == nil {
		if migErr := s.migrateFromJSON(jsonPath); migErr == nil {
			_ = os.Rename(jsonPath, jsonPath+".bak")
		}
	}

	// Create default admin if no users exist
	count := 0
	_ = db.QueryRow("SELECT COUNT(*) FROM users").Scan(&count)
	if count == 0 {
		if err := s.createDefault(); err != nil {
			db.Close()
			return nil, err
		}
	}

	return s, nil
}

func (s *UserStore) migrateFromJSON(jsonPath string) error {
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		return err
	}
	var users []*User
	if err := json.Unmarshal(data, &users); err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, u := range users {
		zonesJSON, _ := json.Marshal(u.Zones)
		_, err := tx.Exec(
			"INSERT OR IGNORE INTO users (id, username, password, role, zones, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
			u.ID, u.Username, u.Password, u.Role, string(zonesJSON), u.CreatedAt, u.UpdatedAt,
		)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *UserStore) createDefault() error {
	hash, err := bcrypt.GenerateFromPassword([]byte("admin"), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = s.db.Exec(
		"INSERT INTO users (id, username, password, role, zones, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
		generateID(), "admin", string(hash), "admin", "[]", now, now,
	)
	return err
}

func (s *UserStore) scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	var zonesJSON string
	var totpSecret sql.NullString
	var totpEnabled sql.NullBool
	err := row.Scan(&u.ID, &u.Username, &u.Password, &u.Role, &zonesJSON, &u.CreatedAt, &u.UpdatedAt, &totpSecret, &totpEnabled)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(zonesJSON), &u.Zones)
	if u.Zones == nil {
		u.Zones = []string{}
	}
	if totpSecret.Valid {
		u.TOTPSecret = totpSecret.String
	}
	if totpEnabled.Valid {
		u.TOTPEnabled = totpEnabled.Bool
	}
	return &u, nil
}

// dummyHash is compared against when the user does not exist, so that login
// timing does not reveal which usernames are valid.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("netio.dns-server/dummy"), bcrypt.DefaultCost)

func (s *UserStore) Authenticate(username, password string) (*User, error) {
	u, err := s.scanUser(s.db.QueryRow(
		"SELECT id, username, password, role, zones, created_at, updated_at, totp_secret, totp_enabled FROM users WHERE username = ?", username,
	))
	if err != nil {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return nil, errors.New("invalid credentials")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.Password), []byte(password)); err != nil {
		return nil, errors.New("invalid credentials")
	}
	return u, nil
}

func (s *UserStore) GetByID(id string) (*User, bool) {
	u, err := s.scanUser(s.db.QueryRow(
		"SELECT id, username, password, role, zones, created_at, updated_at, totp_secret, totp_enabled FROM users WHERE id = ?", id,
	))
	if err != nil {
		return nil, false
	}
	return u, true
}

func (s *UserStore) List() []*User {
	rows, err := s.db.Query("SELECT id, username, password, role, zones, created_at, updated_at, totp_secret, totp_enabled FROM users ORDER BY created_at")
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := s.scanUser(rows)
		if err == nil {
			out = append(out, u)
		}
	}
	return out
}

func (s *UserStore) Create(username, password, role string, zones []string) (*User, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	id := generateID()
	zonesJSON, _ := json.Marshal(zones)

	_, err = s.db.Exec(
		"INSERT INTO users (id, username, password, role, zones, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
		id, username, string(hash), role, string(zonesJSON), now, now,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, errors.New("username already exists")
		}
		return nil, err
	}

	return &User{
		ID: id, Username: username, Password: string(hash),
		Role: role, Zones: zones, CreatedAt: now, UpdatedAt: now,
	}, nil
}

func (s *UserStore) Update(id string, username, password, role string, zones []string) (*User, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	zonesJSON, _ := json.Marshal(zones)

	if password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return nil, err
		}
		res, err := s.db.Exec(
			"UPDATE users SET username=?, password=?, role=?, zones=?, updated_at=?, token_epoch=? WHERE id=?",
			username, string(hash), role, string(zonesJSON), now, time.Now().Unix(), id,
		)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return nil, errors.New("username already exists")
			}
			return nil, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil, errors.New("user not found")
		}
	} else {
		res, err := s.db.Exec(
			"UPDATE users SET username=?, role=?, zones=?, updated_at=? WHERE id=?",
			username, role, string(zonesJSON), now, id,
		)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return nil, errors.New("username already exists")
			}
			return nil, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil, errors.New("user not found")
		}
	}

	u, ok := s.GetByID(id)
	if !ok {
		return nil, errors.New("user not found")
	}
	return u, nil
}

func (s *UserStore) Delete(id string) error {
	res, err := s.db.Exec("DELETE FROM users WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("user not found")
	}
	return nil
}

func (s *UserStore) ChangePassword(id, oldPass, newPass string) error {
	u, ok := s.GetByID(id)
	if !ok {
		return errors.New("user not found")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.Password), []byte(oldPass)); err != nil {
		return errors.New("invalid current password")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(newPass), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = s.db.Exec("UPDATE users SET password=?, updated_at=?, token_epoch=? WHERE id=?", string(hash), now, time.Now().Unix(), id)
	return err
}

// TokenEpoch returns the unix time before which issued tokens are invalid
// (set whenever the password changes), the user's current role and whether
// the user exists.
func (s *UserStore) TokenEpoch(id string) (epoch int64, role string, ok bool) {
	var e sql.NullInt64
	err := s.db.QueryRow("SELECT COALESCE(token_epoch,0), role FROM users WHERE id = ?", id).Scan(&e, &role)
	if err != nil {
		return 0, "", false
	}
	return e.Int64, role, true
}

// CountAdmins returns the number of users with the admin role.
func (s *UserStore) CountAdmins() int {
	n := 0
	_ = s.db.QueryRow("SELECT COUNT(*) FROM users WHERE role = 'admin'").Scan(&n)
	return n
}

// RestoreSuffix marks a user database uploaded through backup restore. It is
// swapped in on the next start, because the live database is held open.
const RestoreSuffix = ".restore"

func applyPendingRestore(dbPath string) {
	pending := dbPath + RestoreSuffix
	if _, err := os.Stat(pending); err != nil {
		return
	}
	_ = os.Rename(dbPath, dbPath+".bak")
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")
	if err := os.Rename(pending, dbPath); err != nil {
		_ = os.Rename(dbPath+".bak", dbPath)
	}
}

// BackupTo writes a consistent snapshot of the user database to path.
func (s *UserStore) BackupTo(path string) error {
	_ = os.Remove(path)
	_, err := s.db.Exec("VACUUM INTO ?", path)
	return err
}

func (s *UserStore) UserCanAccessZone(userID, zoneFQDN string) bool {
	u, ok := s.GetByID(userID)
	if !ok {
		return false
	}
	if u.Role == "admin" {
		return true
	}
	norm := strings.ToLower(strings.TrimSuffix(zoneFQDN, "."))
	for _, z := range u.Zones {
		if strings.ToLower(strings.TrimSuffix(z, ".")) == norm {
			return true
		}
	}
	return false
}

func (s *UserStore) IsDefaultPassword(userID string) bool {
	u, ok := s.GetByID(userID)
	if !ok {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(u.Password), []byte("admin")) == nil
}

func (s *UserStore) SetTOTPSecret(userID, secret string) error {
	_, err := s.db.Exec("UPDATE users SET totp_secret=? WHERE id=?", secret, userID)
	return err
}

func (s *UserStore) EnableTOTP(userID string, enabled bool) error {
	val := 0
	if enabled {
		val = 1
	}
	_, err := s.db.Exec("UPDATE users SET totp_enabled=? WHERE id=?", val, userID)
	return err
}

func (s *UserStore) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

func generateID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
