package notifybridge

import (
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func itoa(n int) string { return strconv.Itoa(n) }

func pgTime(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

func pgText(s string) pgtype.Text { return pgtype.Text{String: s, Valid: s != ""} }
