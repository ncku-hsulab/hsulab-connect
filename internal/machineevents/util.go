package machineevents

import (
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func statusCode(c int) string { return strconv.Itoa(c) }

func pgTimestamp(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

func pgString(s string) pgtype.Text { return pgtype.Text{String: s, Valid: s != ""} }
