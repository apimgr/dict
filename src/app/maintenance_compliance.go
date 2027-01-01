package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
)

var complianceStandards = []string{"gdpr", "ccpa", "hipaa", "soc2", "pci_dss", "iso27001", "fedramp", "lgpd", "pipeda", "appi", "pdpa"}

func runComplianceMaintenance(parts []string, store *database.Store, settings config.Values, output io.Writer, auditLogger *auditlog.Logger) error {
	if len(parts) != 2 || parts[0] != "compliance" || parts[1] != "report" {
		return usageError{message: "usage: --maintenance compliance report"}
	}
	if store == nil {
		return errors.New("compliance report requires an available database")
	}
	counts, err := store.LoadMaintenanceCounts(context.Background(), time.Now())
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(output, "Compliance report"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(output, "Enabled standards:"); err != nil {
		return err
	}
	for _, standard := range complianceStandards {
		value := "disabled"
		if complianceStandardEnabled(settings, standard) {
			value = "enabled"
		}
		if _, err := fmt.Fprintf(output, "  %s: %s\n", standard, value); err != nil {
			return err
		}
	}
	retention, _ := effectiveAuditRetention(settings)
	if _, err := fmt.Fprintf(output, "Retention: audit=%s, security_reports=%dd, backups_max=%d\n", retention, securityReportRetentionDays(settings), settings.Int("backup.retention.daily", 1)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(output, "Counts: owners=%d, resources=%d, active_tokens=%d, open_security_reports=%d, compliance_events_30d=%d\n", counts.Owners, counts.Resources, counts.ActiveTokens, counts.OpenSecurityReports, counts.ComplianceEvents30d); err != nil {
		return err
	}
	lastBackup := "none"
	if counts.LastBackup.Valid {
		lastBackup = i18n.FormatTimeInZone(time.Unix(counts.LastBackup.Int64, 0), settings.String("i18n.default_language", "en"), cliTimeLocation())
	}
	if _, err := fmt.Fprintf(output, "Last backup: %s\n", lastBackup); err != nil {
		return err
	}
	integrity := "unavailable"
	if auditLogger != nil {
		if verifyErr := auditLogger.Verify(); verifyErr != nil {
			file := settings.String("logging.audit_log.file", "audit.log")
			integrity = fmt.Sprintf("broken at %s:1", file)
			if details := auditChainFailureDetails(file, verifyErr); details["line"] != nil {
				integrity = fmt.Sprintf("broken at %s:%v", file, details["line"])
			}
		} else {
			entryCount, countErr := auditLogger.EntryCount()
			if countErr != nil {
				integrity = "unavailable"
			} else {
				integrity = fmt.Sprintf("intact (%d entries)", entryCount)
			}
		}
	}
	_, err = fmt.Fprintf(output, "Audit log integrity: %s\n", integrity)
	return err
}
