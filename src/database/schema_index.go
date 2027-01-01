package database

import (
	"errors"
	"strings"

	mysql "github.com/go-sql-driver/mysql"
)

func isExistingIndexError(err error, dialect SQLDialect) bool {
	if err == nil || dialect != dialectMySQL {
		return false
	}
	var driverError *mysql.MySQLError
	if errors.As(err, &driverError) && driverError.Number == 1061 {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "duplicate key name") || strings.Contains(message, "already exists")
}
