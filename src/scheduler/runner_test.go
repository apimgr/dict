package scheduler

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apimgr/dict/src/database"
)

func TestRunnerCatchesUpAndContainsTaskPanic(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	ctx := context.Background()
	if err := store.SyncSchedulerTasks(ctx, []database.SchedulerTask{{ID: "panic-check", Name: "Panic check", Enabled: true, Schedule: "@every 10s"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSchedulerTaskNextRun(ctx, "panic-check", time.Now().Add(-30*time.Second).Unix()); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{}, 1)
	runner, err := NewRunner(store, []TaskDefinition{{
		ID: "panic-check", Name: "Panic check", Expression: "@every 10s", Enabled: true,
		Handler: func(context.Context) error {
			started <- struct{}{}
			panic("isolated failure")
		},
	}}, time.UTC, time.Hour, "test-node", nil)
	if err != nil {
		t.Fatal(err)
	}
	runner.interval = 10 * time.Millisecond
	if err := runner.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if !runner.Healthy() {
		t.Fatal("scheduler heartbeat reported unhealthy after start")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("missed task was not started")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		tasks, err := store.LoadSchedulerTasks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(tasks) == 1 && tasks[0].LastStatus == "failed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("panic completion was not persisted before shutdown: %#v", tasks)
		}
		time.Sleep(10 * time.Millisecond)
	}
	stopContext, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := runner.Stop(stopContext); err != nil {
		t.Fatalf("stop scheduler: %v", err)
	}
	if runner.Healthy() {
		t.Fatal("scheduler heartbeat reported healthy after stop")
	}
	tasks, err := store.LoadSchedulerTasks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 1 || tasks[0].LastStatus != "failed" || tasks[0].FailCount != 1 || !strings.Contains(tasks[0].LastError, "isolated failure") {
		t.Fatalf("panic was not persisted as one failed run: %#v", tasks)
	}
}

func TestRunnerNotifiesOnlyCompletedTaskOutcomes(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	ctx := context.Background()
	definitions := []database.SchedulerTask{
		{ID: "notify-failure", Name: "Notify failure", Enabled: true, Schedule: "@every 10s"},
		{ID: "notify-success", Name: "Notify success", Enabled: true, Schedule: "@every 10s"},
	}
	if err := store.SyncSchedulerTasks(ctx, definitions); err != nil {
		t.Fatal(err)
	}
	for _, definition := range definitions {
		if err := store.SetSchedulerTaskNextRun(ctx, definition.ID, time.Now().Add(-time.Second).Unix()); err != nil {
			t.Fatal(err)
		}
	}
	type outcome struct {
		name string
		err  error
		next time.Time
	}
	outcomes := make(chan outcome, 2)
	failureLogLevel := make(chan string, 4)
	var failureAttempts atomic.Int32
	runner, err := NewRunner(store, []TaskDefinition{
		{
			ID: "notify-failure", Name: "Notify failure", Expression: "@every 10s", Enabled: true,
			RetryOnFail: true, RetryDelay: 10 * time.Millisecond, WarnOnFail: true,
			Handler: func(context.Context) error {
				failureAttempts.Add(1)
				return errors.New("failure detail")
			},
			OnFailure: func(_ context.Context, taskErr error, next time.Time) {
				outcomes <- outcome{name: "failure", err: taskErr, next: next}
			},
		},
		{
			ID: "notify-success", Name: "Notify success", Expression: "@every 10s", Enabled: true,
			Handler: func(context.Context) error { return nil },
			OnSuccess: func(_ context.Context, finished time.Time) {
				outcomes <- outcome{name: "success", next: finished}
			},
		},
	}, time.UTC, time.Hour, "test-node", func(level, message string) {
		if strings.Contains(message, "scheduler task notify-failure failed:") {
			failureLogLevel <- level
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	runner.interval = 10 * time.Millisecond
	if err := runner.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stopContext, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := runner.Stop(stopContext); err != nil {
			t.Errorf("stop scheduler: %v", err)
		}
	}()
	seen := make(map[string]outcome, 2)
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for len(seen) < 2 {
		select {
		case result := <-outcomes:
			seen[result.name] = result
		case <-timer.C:
			t.Fatalf("scheduler outcome callbacks timed out: %#v", seen)
		}
	}
	if got := seen["failure"].err; got == nil || got.Error() != "failure detail" {
		t.Fatalf("failure callback error = %v", got)
	}
	if got := failureAttempts.Load(); got != 4 {
		t.Fatalf("failure callback ran after %d attempts, want callback after the initial run and 3 retries", got)
	}
	if seen["failure"].next.IsZero() || seen["success"].next.IsZero() {
		t.Fatalf("callback timestamps were not supplied: %#v", seen)
	}
	select {
	case level := <-failureLogLevel:
		if level != "WARN" {
			t.Fatalf("warning-only task failure logged at %s", level)
		}
	case <-time.After(time.Second):
		t.Fatal("warning-only task failure log was not emitted")
	}
}

func TestRunnerRegistersAndRemovesModeBoundTasksAtRuntime(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	runner, err := NewRunner(store, []TaskDefinition{{
		ID: "base", Name: "Base", Expression: "@every 10m", Enabled: true,
		Handler: func(context.Context) error { return nil },
	}}, time.UTC, time.Hour, "test-node", nil)
	if err != nil {
		t.Fatal(err)
	}
	runner.interval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := runner.Start(ctx); err != nil {
		t.Fatal(err)
	}
	definition := TaskDefinition{
		ID: "mode_bound", Name: "Mode bound", Expression: "@every 10m", Enabled: true,
		Timeout: time.Minute,
		Handler: func(context.Context) error { return nil },
	}
	if err := runner.UpdateTask(ctx, definition); err != nil {
		t.Fatalf("register mode-bound task: %v", err)
	}
	tasks, err := store.LoadSchedulerTasks(ctx)
	if err != nil || len(tasks) != 2 {
		t.Fatalf("registered task inventory = %#v, %v", tasks, err)
	}
	if err := runner.RemoveTask(ctx, definition.ID); err != nil {
		t.Fatalf("remove mode-bound task: %v", err)
	}
	runner.mu.Lock()
	_, registered := runner.current[definition.ID]
	runner.mu.Unlock()
	if registered {
		t.Fatal("mode-bound task remained registered after removal")
	}
	tasks, err = store.LoadSchedulerTasks(ctx)
	if err != nil || len(tasks) != 2 || tasks[1].Enabled {
		t.Fatalf("removed task persistence = %#v, %v", tasks, err)
	}
	stopContext, stopCancel := context.WithTimeout(context.Background(), time.Second)
	defer stopCancel()
	if err := runner.Stop(stopContext); err != nil {
		t.Fatalf("stop scheduler: %v", err)
	}
}

func TestRunManualTaskCallsManualAuditHookAfterDurableCompletion(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	if err := store.SyncSchedulerTasks(ctx, []database.SchedulerTask{{ID: "manual-check", Name: "Manual check", Enabled: true, Schedule: "@every 1h"}}); err != nil {
		t.Fatal(err)
	}
	called := false
	definition := TaskDefinition{
		ID: "manual-check", Name: "Manual check", Expression: "@every 1h", Enabled: true,
		Handler: func(context.Context) error { return nil },
		OnManual: func(_ context.Context, status string, runErr error) {
			called = true
			if status != "success" || runErr != nil {
				t.Errorf("manual callback = status %q, error %v", status, runErr)
			}
		},
	}
	if err := RunManualTask(ctx, store, definition, "test-cli"); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("manual completion callback was not called")
	}
	history, err := store.LoadSchedulerHistory(ctx, "manual-check", 1)
	if err != nil || len(history) != 1 || history[0].Status != "success" {
		t.Fatalf("manual run was not persisted before callback: %#v, %v", history, err)
	}
}

func TestRunnerRejectsDuplicateTaskAndInvalidSchedule(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := func(context.Context) error { return nil }
	for _, definitions := range [][]TaskDefinition{
		{{ID: "same", Name: "One", Expression: "@daily", Handler: handler}, {ID: "same", Name: "Two", Expression: "@daily", Handler: handler}},
		{{ID: "bad", Name: "Bad", Expression: "not a schedule", Handler: handler}},
	} {
		if _, err := NewRunner(store, definitions, time.UTC, time.Hour, "test-node", nil); err == nil {
			t.Fatalf("NewRunner(%#v) succeeded", definitions)
		}
	}
}

func TestRunnerRejectsDisabledNonSkippableTask(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	_, err = NewRunner(store, []TaskDefinition{{
		ID: "required", Name: "Required", Expression: "@daily", Enabled: false,
		Handler: func(context.Context) error { return nil },
	}}, time.UTC, time.Hour, "test-node", nil)
	if err == nil || !strings.Contains(err.Error(), "cannot be disabled") {
		t.Fatalf("disabled non-skippable task returned %v", err)
	}
}

func TestRunnerAppliesTaskEnablementOnConfigurationReload(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.SyncSchedulerTasks(context.Background(), []database.SchedulerTask{{
		ID: "reloadable", Name: "Reloadable", Enabled: true, Schedule: "@every 10s",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSchedulerTaskNextRun(context.Background(), "reloadable", time.Now().Add(-time.Second).Unix()); err != nil {
		t.Fatal(err)
	}
	runs := make(chan struct{}, 1)
	runner, err := NewRunner(store, []TaskDefinition{{
		ID: "reloadable", Name: "Reloadable", Expression: "@every 10s", Enabled: true,
		Skippable: true,
		Handler:   func(context.Context) error { runs <- struct{}{}; return nil },
	}}, time.UTC, time.Minute, "test-node", nil)
	if err != nil {
		t.Fatal(err)
	}
	runner.interval = 10 * time.Millisecond
	if err := runner.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := runner.Stop(ctx); err != nil {
			t.Errorf("stop scheduler: %v", err)
		}
	}()
	if err := runner.SetTaskEnabled(context.Background(), "reloadable", false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-runs:
		t.Fatal("disabled task ran before configuration reload")
	case <-time.After(30 * time.Millisecond):
	}
	if err := runner.SetTaskEnabled(context.Background(), "reloadable", true); err != nil {
		t.Fatal(err)
	}
	select {
	case <-runs:
	case <-time.After(time.Second):
		t.Fatal("enabled task did not run after configuration reload")
	}
}

func TestRunnerAppliesScheduleAndTimeoutOnConfigurationReload(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	deadlineRemaining := make(chan time.Duration, 1)
	handler := func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		if ok {
			deadlineRemaining <- time.Until(deadline)
		}
		return nil
	}
	definition := TaskDefinition{
		ID: "reloadable", Name: "Reloadable", Expression: "@every 1h", Timeout: time.Hour, Skippable: true,
		Handler: handler,
	}
	runner, err := NewRunner(store, []TaskDefinition{definition}, time.UTC, time.Hour, "test-node", nil)
	if err != nil {
		t.Fatal(err)
	}
	runner.interval = 5 * time.Millisecond
	if err := runner.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := runner.Stop(ctx); err != nil {
			t.Errorf("stop scheduler: %v", err)
		}
	}()
	definition.Expression = "@every 10s"
	definition.Enabled = true
	definition.Timeout = 200 * time.Millisecond
	definition.RetryDelay = 5 * time.Minute
	if err := runner.UpdateTask(context.Background(), definition); err != nil {
		t.Fatal(err)
	}
	select {
	case remaining := <-deadlineRemaining:
		if remaining < 150*time.Millisecond || remaining > 250*time.Millisecond {
			t.Fatalf("reloaded task deadline remaining = %s, want about 200ms", remaining)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("task did not run after its schedule was reloaded")
	}
	tasks, err := store.LoadSchedulerTasks(context.Background())
	if err != nil || len(tasks) != 1 || tasks[0].Schedule != "@every 10s" || !tasks[0].Enabled {
		t.Fatalf("persisted reloaded task = %#v, %v", tasks, err)
	}
}

func TestRunnerPersistsThreeExponentialRetries(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	if err := store.SyncSchedulerTasks(ctx, []database.SchedulerTask{{
		ID: "retryable", Name: "Retryable", Enabled: true, Schedule: "@every 10s",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSchedulerTaskNextRun(ctx, "retryable", time.Now().Add(-time.Second).Unix()); err != nil {
		t.Fatal(err)
	}
	var runs atomic.Int32
	runner, err := NewRunner(store, []TaskDefinition{{
		ID: "retryable", Name: "Retryable", Expression: "@every 10s", Enabled: true,
		Timeout: time.Second, RetryOnFail: true, RetryDelay: time.Second,
		Handler: func(context.Context) error {
			runs.Add(1)
			return errors.New("retry me")
		},
	}}, time.UTC, time.Hour, "test-node", nil)
	if err != nil {
		t.Fatal(err)
	}
	runner.interval = 5 * time.Millisecond
	if err := runner.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stopContext, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := runner.Stop(stopContext); err != nil {
			t.Errorf("stop scheduler: %v", err)
		}
	}()
	deadline := time.After(9 * time.Second)
	for runs.Load() < 4 {
		select {
		case <-deadline:
			t.Fatalf("scheduler performed %d failed attempts, want initial run plus 3 retries", runs.Load())
		case <-time.After(20 * time.Millisecond):
		}
	}
	time.Sleep(500 * time.Millisecond)
	if got := runs.Load(); got != 4 {
		t.Fatalf("scheduler performed %d attempts, want exactly 4 before the next regular schedule", got)
	}
	tasks, err := store.LoadSchedulerTasks(ctx)
	if err != nil || len(tasks) != 1 || tasks[0].FailCount != 4 || tasks[0].LastStatus != "failed" {
		t.Fatalf("task after retry exhaustion = %#v, %v", tasks, err)
	}
	history, err := store.LoadSchedulerHistory(ctx, "retryable", 100)
	if err != nil || len(history) != 4 {
		t.Fatalf("retry history = %#v, %v", history, err)
	}
	for _, entry := range history {
		if entry.Status != "failed" {
			t.Fatalf("retry history contains status %q", entry.Status)
		}
	}
}

func TestRunnerStopTimeoutMarksInFlightTaskInterrupted(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	if err := store.SyncSchedulerTasks(ctx, []database.SchedulerTask{{ID: "blocked", Name: "Blocked", Enabled: true, Schedule: "@every 10s"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSchedulerTaskNextRun(ctx, "blocked", time.Now().Add(-time.Second).Unix()); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	runner, err := NewRunner(store, []TaskDefinition{{
		ID: "blocked", Name: "Blocked", Expression: "@every 10s", Enabled: true,
		Handler: func(context.Context) error { close(started); <-release; return nil },
	}}, time.UTC, time.Minute, "test-node", nil)
	if err != nil {
		t.Fatal(err)
	}
	runner.interval = 10 * time.Millisecond
	if err := runner.Start(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("blocking task did not start")
	}
	stopContext, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	err = runner.Stop(stopContext)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timed-out stop error = %v", err)
	}
	tasks, err := store.LoadSchedulerTasks(ctx)
	if err != nil || len(tasks) != 1 || tasks[0].LastStatus != "interrupted" || tasks[0].LockedBy != "" || tasks[0].FailCount != 0 {
		t.Fatalf("task after shutdown timeout = %#v, %v", tasks, err)
	}
	close(release)
	finishContext, finishCancel := context.WithTimeout(ctx, time.Second)
	defer finishCancel()
	if err := runner.Stop(finishContext); err != nil {
		t.Fatalf("finish stopped scheduler: %v", err)
	}
}
