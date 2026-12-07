package platform

import (
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"net/http"
	"strings"
	"time"
)

func (s *Server) requestRebind(w http.ResponseWriter, r *http.Request) error {
	p, e := s.user(r)
	if e != nil {
		return e
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if e = decode(r, &in); e != nil {
		return e
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if len(in.Reason) < 1 || len(in.Reason) > 1000 {
		return bad("INVALID_REASON")
	}
	tx, e := s.DB.Begin(r.Context())
	if e != nil {
		return e
	}
	defer tx.Rollback(r.Context())
	var owner string
	e = tx.QueryRow(r.Context(), `SELECT owner_id FROM platform_devices WHERE id=$1 AND owner_id=$2 FOR UPDATE`, r.PathValue("id"), p.ID).Scan(&owner)
	if errors.Is(e, pgx.ErrNoRows) {
		return notFound
	}
	if e != nil {
		return e
	}
	id := randomToken()
	_, e = tx.Exec(r.Context(), `INSERT INTO platform_rebind_requests(id,device_id,owner_id,reason) VALUES($1,$2,$3,$4)`, id, r.PathValue("id"), p.ID, in.Reason)
	var pe *pgconn.PgError
	if errors.As(e, &pe) && pe.Code == "23505" {
		return apiError{409, "REQUEST_ALREADY_PENDING"}
	}
	if e != nil {
		return e
	}
	if e = audit(r.Context(), tx, p, owner, r.PathValue("id"), "device.rebind_requested"); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	return respond(w, 201, map[string]string{"id": id, "status": "pending"})
}
func (s *Server) rebindRequests(w http.ResponseWriter, r *http.Request) error {
	p, e := s.user(r)
	if e != nil {
		return e
	}
	rows, e := s.DB.Query(r.Context(), `SELECT q.id,q.device_id,d.name,q.reason,q.status,q.created_at FROM platform_rebind_requests q JOIN platform_devices d ON d.id=q.device_id WHERE q.owner_id=$1 OR $2='admin' ORDER BY q.created_at DESC LIMIT 100`, p.ID, p.Role)
	if e != nil {
		return e
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, device, name, reason, status string
		var at time.Time
		if e = rows.Scan(&id, &device, &name, &reason, &status, &at); e != nil {
			return e
		}
		out = append(out, map[string]any{"id": id, "device_id": device, "name": name, "reason": reason, "status": status, "created_at": at})
	}
	if e = rows.Err(); e != nil {
		return e
	}
	return respond(w, 200, out)
}
func (s *Server) rejectRebind(w http.ResponseWriter, r *http.Request) error {
	p, e := s.user(r)
	if e != nil {
		return e
	}
	if p.Role != "admin" {
		return apiError{403, "ADMIN_REQUIRED"}
	}
	tx, e := s.DB.Begin(r.Context())
	if e != nil {
		return e
	}
	defer tx.Rollback(r.Context())
	var owner, id string
	e = tx.QueryRow(r.Context(), `UPDATE platform_rebind_requests SET status='rejected',resolved_at=now() WHERE id=$1 AND status='pending' RETURNING owner_id,device_id`, r.PathValue("id")).Scan(&owner, &id)
	if errors.Is(e, pgx.ErrNoRows) {
		return notFound
	}
	if e != nil {
		return e
	}
	if e = audit(r.Context(), tx, p, owner, id, "device.rebind_rejected"); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	return respond(w, 200, map[string]bool{"ok": true})
}
