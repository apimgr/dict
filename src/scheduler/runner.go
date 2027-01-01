package scheduler

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/dict/src/database"
)

type TaskHandler func(context.Context) error

type TaskObserver interface {
	SchedulerTaskStarted(string)
	SchedulerTaskFinished(string, string, time.Duration, time.Time)
}

type TaskDefinition struct {
	ID          string
	Name        string
	Expression  string
	Enabled     bool
	Skippable   bool
	Timeout     time.Duration
	RetryOnFail bool
	RetryDelay  time.Duration
	WarnOnFail  bool
	UTC         bool
	Handler     TaskHandler
	OnSuccess   func(context.Context, time.Time)
	OnFailure   func(context.Context, error, time.Time)
	OnManual    func(context.Context, string, error)
}

type TaskStore interface {
	SyncSchedulerTasks(context.Context, []database.SchedulerTask) error
	RecoverSchedulerTasks(context.Context, string, int64, map[string]time.Duration, func(int) bool) error
	LoadSchedulerTasks(context.Context) ([]database.SchedulerTask, error)
	SetSchedulerTaskNextRun(context.Context, string, int64) error
	SetSchedulerTaskEnabled(context.Context, string, bool) error
	UpdateSchedulerTaskConfig(context.Context, string, string, bool) error
	ConsecutiveSchedulerFailures(context.Context, string, int) (int, error)
	InterruptSchedulerTasks(context.Context, string, int64) error
	AcquireSchedulerTask(context.Context, string, string, int64, time.Duration) (bool, error)
	MarkSchedulerTaskRunning(context.Context, string, string) error
	CompleteSchedulerTask(context.Context, database.SchedulerRun) error
}

type Runner struct {
	store     TaskStore
	tasks     []runtimeTask
	location  *time.Location
	catchUp   time.Duration
	nodeID    string
	logf      func(level, message string)
	interval  time.Duration
	mu        sync.Mutex
	started   bool
	cancel    context.CancelFunc
	done      chan struct{}
	workers   sync.WaitGroup
	heartbeat atomic.Int64
	active    atomic.Bool
	enabled   map[string]*atomic.Bool
	current   map[string]TaskDefinition
	updates   chan taskUpdate
	observer  TaskObserver
}

type runtimeTask struct {
	definition TaskDefinition
	schedule   Schedule
}

type taskUpdate struct {
	definition TaskDefinition
	schedule   Schedule
	result     chan error
	register   bool
	remove     bool
}

type finishedTask struct {
	id      string
	retryAt *int64
}

func NewRunner(store TaskStore, definitions []TaskDefinition, location *time.Location, catchUp time.Duration, nodeID string, logf func(level, message string), observers ...TaskObserver) (*Runner, error) {
	if store == nil {
		return nil, errors.New("scheduler store is required")
	}
	if location == nil {
		location = time.UTC
	}
	if catchUp < 0 {
		return nil, errors.New("scheduler catch-up window cannot be negative")
	}
	if strings.TrimSpace(nodeID) == "" {
		return nil, errors.New("scheduler node id is required")
	}
	if logf == nil {
		logf = func(string, string) {}
	}
	if len(observers) > 1 {
		return nil, errors.New("only one scheduler task observer is supported")
	}
	runner := &Runner{store: store, location: location, catchUp: catchUp, nodeID: nodeID, logf: logf, interval: time.Second, done: make(chan struct{}), enabled: make(map[string]*atomic.Bool), current: make(map[string]TaskDefinition), updates: make(chan taskUpdate)}
	if len(observers) == 1 {
		runner.observer = observers[0]
	}
	seen := make(map[string]struct{}, len(definitions))
	for _, definition := range definitions {
		if strings.TrimSpace(definition.ID) == "" || strings.TrimSpace(definition.Name) == "" || definition.Handler == nil {
			return nil, errors.New("scheduler task id, name, and handler are required")
		}
		if !definition.Enabled && !definition.Skippable {
			return nil, fmt.Errorf("scheduler task %q cannot be disabled", definition.ID)
		}
		if _, exists := seen[definition.ID]; exists {
			return nil, fmt.Errorf("duplicate scheduler task %q", definition.ID)
		}
		seen[definition.ID] = struct{}{}
		if definition.Timeout <= 0 {
			definition.Timeout = time.Hour
		}
		schedule, err := ParseSchedule(definition.Expression)
		if err != nil {
			return nil, fmt.Errorf("task %q schedule: %w", definition.ID, err)
		}
		runner.tasks = append(runner.tasks, runtimeTask{definition: definition, schedule: schedule})
		taskEnabled := &atomic.Bool{}
		taskEnabled.Store(definition.Enabled)
		runner.enabled[definition.ID] = taskEnabled
		runner.current[definition.ID] = definition
	}
	sort.Slice(runner.tasks, func(i, j int) bool { return runner.tasks[i].definition.ID < runner.tasks[j].definition.ID })
	return runner, nil
}

func (r *Runner) Start(parent context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started {
		return errors.New("scheduler is already started")
	}
	if parent == nil {
		return errors.New("scheduler context is required")
	}
	definitions := make([]database.SchedulerTask, 0, len(r.tasks))
	for _, task := range r.tasks {
		definitions = append(definitions, database.SchedulerTask{
			ID: task.definition.ID, Name: task.definition.Name,
			Enabled: task.definition.Enabled, Schedule: task.definition.Expression,
		})
	}
	if err := r.store.SyncSchedulerTasks(parent, definitions); err != nil {
		return fmt.Errorf("sync scheduler tasks: %w", err)
	}
	leases := make(map[string]time.Duration, len(r.tasks))
	for _, task := range r.tasks {
		lease := 2 * task.definition.Timeout
		if lease < 10*time.Minute {
			lease = 10 * time.Minute
		}
		leases[task.definition.ID] = lease
	}
	if err := r.store.RecoverSchedulerTasks(parent, r.nodeID, time.Now().Unix(), leases, processAlive); err != nil {
		return fmt.Errorf("recover scheduler state: %w", err)
	}
	rows, err := r.store.LoadSchedulerTasks(parent)
	if err != nil {
		return fmt.Errorf("load scheduler tasks: %w", err)
	}
	state := make(map[string]database.SchedulerTask, len(rows))
	for _, row := range rows {
		state[row.ID] = row
	}
	next := make(map[string]time.Time, len(r.tasks))
	now := time.Now()
	for _, task := range r.tasks {
		row := state[task.definition.ID]
		nextRun := now
		if row.NextRun != nil {
			nextRun = time.Unix(*row.NextRun, 0)
			if nextRun.Before(now) && now.Sub(nextRun) > r.catchUp {
				nextRun = task.schedule.Next(now, taskLocation(task.definition, r.location))
			}
		} else {
			nextRun = task.schedule.Next(now, taskLocation(task.definition, r.location))
		}
		if row.LastStatus == "interrupted" {
			nextRun = now
		}
		if !task.definition.Enabled {
			nextRun = task.schedule.Next(now, taskLocation(task.definition, r.location))
		}
		if nextRun.IsZero() {
			return fmt.Errorf("task %q has no next run within the supported schedule horizon", task.definition.ID)
		}
		next[task.definition.ID] = nextRun
		if err := r.store.SetSchedulerTaskNextRun(parent, task.definition.ID, nextRun.Unix()); err != nil {
			return fmt.Errorf("save next run for task %q: %w", task.definition.ID, err)
		}
	}
	ctx, cancel := context.WithCancel(parent)
	r.cancel = cancel
	r.started = true
	registered := make([]string, 0, len(r.tasks))
	for _, task := range r.tasks {
		if r.enabled[task.definition.ID].Load() {
			registered = append(registered, task.definition.ID)
		}
	}
	r.logf("INFO", "scheduler started with tasks: "+strings.Join(registered, ", "))
	r.heartbeat.Store(time.Now().UnixNano())
	r.active.Store(true)
	go r.loop(ctx, next)
	return nil
}

func (r *Runner) Healthy() bool {
	last := r.heartbeat.Load()
	return r.active.Load() && last > 0 && time.Since(time.Unix(0, last)) <= 2*r.interval
}

func (r *Runner) SetTaskEnabled(ctx context.Context, taskID string, enabled bool) error {
	r.mu.Lock()
	definition, exists := r.current[taskID]
	r.mu.Unlock()
	if !exists {
		return fmt.Errorf("scheduler task %q is not registered", taskID)
	}
	definition.Enabled = enabled
	return r.UpdateTask(ctx, definition)
}

func (r *Runner) UpdateTask(ctx context.Context, definition TaskDefinition) error {
	if ctx == nil {
		return errors.New("scheduler configuration context is required")
	}
	schedule, err := ParseSchedule(definition.Expression)
	if err != nil {
		return fmt.Errorf("task %q schedule: %w", definition.ID, err)
	}
	if definition.Timeout <= 0 || definition.Handler == nil {
		return fmt.Errorf("task %q requires a positive timeout and handler", definition.ID)
	}
	if !definition.Enabled && !definition.Skippable {
		return fmt.Errorf("scheduler task %q cannot be disabled", definition.ID)
	}
	if definition.RetryOnFail && definition.RetryDelay <= 0 {
		return fmt.Errorf("task %q retry delay must be positive", definition.ID)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started {
		return errors.New("scheduler is not started")
	}
	_, exists := r.current[definition.ID]
	if exists {
		if err := r.store.UpdateSchedulerTaskConfig(ctx, definition.ID, definition.Expression, definition.Enabled); err != nil {
			return fmt.Errorf("persist scheduler task %q configuration: %w", definition.ID, err)
		}
	} else if err := r.store.SyncSchedulerTasks(ctx, []database.SchedulerTask{{
		ID: definition.ID, Name: definition.Name, Enabled: definition.Enabled, Schedule: definition.Expression,
	}}); err != nil {
		return fmt.Errorf("register scheduler task %q: %w", definition.ID, err)
	}
	update := taskUpdate{definition: definition, schedule: schedule, result: make(chan error, 1), register: !exists}
	select {
	case r.updates <- update:
	case <-ctx.Done():
		return ctx.Err()
	case <-r.done:
		return errors.New("scheduler stopped while applying configuration")
	}
	select {
	case err := <-update.result:
		if err != nil {
			return err
		}
		r.current[definition.ID] = definition
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-r.done:
		return errors.New("scheduler stopped while applying configuration")
	}
}

func (r *Runner) RemoveTask(ctx context.Context, taskID string) error {
	if ctx == nil {
		return errors.New("scheduler configuration context is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started {
		return errors.New("scheduler is not started")
	}
	if _, exists := r.current[taskID]; !exists {
		return nil
	}
	update := taskUpdate{definition: TaskDefinition{ID: taskID}, result: make(chan error, 1), remove: true}
	select {
	case r.updates <- update:
	case <-ctx.Done():
		return ctx.Err()
	case <-r.done:
		return errors.New("scheduler stopped while applying configuration")
	}
	select {
	case err := <-update.result:
		if err != nil {
			return err
		}
		delete(r.current, taskID)
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-r.done:
		return errors.New("scheduler stopped while applying configuration")
	}
}

func RunManualTask(ctx context.Context, store TaskStore, definition TaskDefinition, holder string, observers ...TaskObserver) error {
	if ctx == nil || store == nil || strings.TrimSpace(holder) == "" || strings.TrimSpace(definition.ID) == "" || definition.Handler == nil {
		return errors.New("manual scheduler run requires context, store, task, handler, and lock holder")
	}
	if !definition.Enabled {
		return fmt.Errorf("scheduler task %q is disabled", definition.ID)
	}
	if definition.Timeout <= 0 {
		definition.Timeout = time.Hour
	}
	lease := 2 * definition.Timeout
	if lease < 10*time.Minute {
		lease = 10 * time.Minute
	}
	started := time.Now()
	acquired, err := store.AcquireSchedulerTask(ctx, definition.ID, holder, started.Unix(), lease)
	if err != nil {
		return fmt.Errorf("acquire scheduler task %q: %w", definition.ID, err)
	}
	if !acquired {
		return fmt.Errorf("scheduler task %q is already running or disabled", definition.ID)
	}
	if err := store.MarkSchedulerTaskRunning(ctx, definition.ID, holder); err != nil {
		return fmt.Errorf("mark scheduler task %q running: %w", definition.ID, err)
	}
	var observer TaskObserver
	if len(observers) > 0 {
		observer = observers[0]
	}
	if observer != nil {
		observer.SchedulerTaskStarted(definition.ID)
	}
	runContext, cancel := context.WithTimeout(ctx, definition.Timeout)
	err = runTask(runContext, definition.Handler)
	cancel()
	finished := time.Now()
	if observer != nil {
		observer.SchedulerTaskFinished(definition.ID, statusForMetrics(err), finished.Sub(started), finished)
	}
	status := "success"
	if err != nil {
		status = "failed"
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			status = "interrupted"
		}
	}
	retryAt, _, retryErr := retryNextRun(ctx, store, definition, status, finished)
	completionErr := store.CompleteSchedulerTask(context.Background(), database.SchedulerRun{
		TaskID: definition.ID, Holder: holder, StartedAt: started.Unix(), FinishedAt: finished.Unix(),
		Status: status, Error: errorText(err), DurationMS: finished.Sub(started).Milliseconds(), NextRun: retryAt,
	})
	if completionErr != nil {
		return errors.Join(err, retryErr, fmt.Errorf("record scheduler task %q completion: %w", definition.ID, completionErr))
	}
	if status == "success" && definition.OnSuccess != nil {
		definition.OnSuccess(context.Background(), finished)
	}
	if status == "failed" && retryAt == nil && definition.OnFailure != nil {
		nextRun := finished
		if schedule, scheduleErr := ParseSchedule(definition.Expression); scheduleErr == nil {
			nextRun = schedule.Next(finished, taskLocation(definition, time.Local))
		}
		definition.OnFailure(context.Background(), err, nextRun)
	}
	if definition.OnManual != nil {
		definition.OnManual(context.Background(), status, err)
	}
	return errors.Join(err, retryErr)
}

func (r *Runner) loop(ctx context.Context, next map[string]time.Time) {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	defer func() {
		r.workers.Wait()
		r.active.Store(false)
		close(r.done)
	}()
	running := make(map[string]bool)
	finished := make(chan finishedTask, len(r.tasks))
	tasks := make(map[string]runtimeTask, len(r.tasks))
	for _, task := range r.tasks {
		tasks[task.definition.ID] = task
	}
	for {
		r.heartbeat.Store(time.Now().UnixNano())
		select {
		case <-ctx.Done():
			return
		case completed := <-finished:
			running[completed.id] = false
			if completed.retryAt != nil {
				next[completed.id] = time.Unix(*completed.retryAt, 0)
			}
		case update := <-r.updates:
			if update.remove {
				if running[update.definition.ID] {
					update.result <- fmt.Errorf("scheduler task %q is running", update.definition.ID)
					continue
				}
				if err := r.store.SetSchedulerTaskEnabled(ctx, update.definition.ID, false); err != nil {
					update.result <- fmt.Errorf("disable scheduler task %q: %w", update.definition.ID, err)
					continue
				}
				delete(tasks, update.definition.ID)
				delete(next, update.definition.ID)
				delete(r.enabled, update.definition.ID)
				update.result <- nil
				continue
			}
			if update.register {
				updatedNext := update.schedule.Next(time.Now(), taskLocation(update.definition, r.location))
				if updatedNext.IsZero() {
					update.result <- fmt.Errorf("task %q has no next run within the supported schedule horizon", update.definition.ID)
					continue
				}
				if err := r.store.SetSchedulerTaskNextRun(ctx, update.definition.ID, updatedNext.Unix()); err != nil {
					update.result <- fmt.Errorf("save next run for task %q: %w", update.definition.ID, err)
					continue
				}
				tasks[update.definition.ID] = runtimeTask{definition: update.definition, schedule: update.schedule}
				next[update.definition.ID] = updatedNext
				running[update.definition.ID] = false
				r.enabled[update.definition.ID] = &atomic.Bool{}
				r.enabled[update.definition.ID].Store(update.definition.Enabled)
				update.result <- nil
				continue
			}
			previous := tasks[update.definition.ID]
			if previous.definition.Expression != update.definition.Expression {
				updatedNext := update.schedule.Next(time.Now(), taskLocation(update.definition, r.location))
				if updatedNext.IsZero() {
					update.result <- fmt.Errorf("task %q has no next run within the supported schedule horizon", update.definition.ID)
					continue
				}
				if err := r.store.SetSchedulerTaskNextRun(ctx, update.definition.ID, updatedNext.Unix()); err != nil {
					update.result <- fmt.Errorf("save next run for task %q: %w", update.definition.ID, err)
					continue
				}
				next[update.definition.ID] = updatedNext
			}
			tasks[update.definition.ID] = runtimeTask{definition: update.definition, schedule: update.schedule}
			r.enabled[update.definition.ID].Store(update.definition.Enabled)
			update.result <- nil
		case <-ticker.C:
		}
		now := time.Now()
		due := make([]runtimeTask, 0, len(r.tasks))
		for _, task := range tasks {
			id := task.definition.ID
			if !r.enabled[id].Load() || running[id] || next[id].After(now) {
				continue
			}
			due = append(due, task)
		}
		sort.SliceStable(due, func(i, j int) bool {
			left := next[due[i].definition.ID]
			right := next[due[j].definition.ID]
			if left.Equal(right) {
				return due[i].definition.ID < due[j].definition.ID
			}
			return left.Before(right)
		})
		for _, task := range due {
			id := task.definition.ID
			nextRun := task.schedule.Next(now, taskLocation(task.definition, r.location))
			if nextRun.IsZero() {
				r.logf("ERROR", fmt.Sprintf("scheduler task %s has no next run", id))
				continue
			}
			next[id] = nextRun
			if err := r.store.SetSchedulerTaskNextRun(ctx, id, nextRun.Unix()); err != nil {
				r.logf("ERROR", fmt.Sprintf("save next run for task %s: %v", id, err))
				continue
			}
			running[id] = true
			r.workers.Add(1)
			go func(task runtimeTask) {
				defer r.workers.Done()
				retryAt := r.execute(ctx, task)
				finished <- finishedTask{id: task.definition.ID, retryAt: retryAt}
			}(task)
		}
	}
}

func (r *Runner) execute(parent context.Context, task runtimeTask) *int64 {
	definition := task.definition
	now := time.Now()
	lease := definition.Timeout * 2
	if lease < 10*time.Minute {
		lease = 10 * time.Minute
	}
	acquired, err := r.store.AcquireSchedulerTask(parent, definition.ID, r.nodeID, now.Unix(), lease)
	if err != nil {
		r.logf("ERROR", fmt.Sprintf("acquire scheduler task %s: %v", definition.ID, err))
		return nil
	}
	if !acquired {
		return nil
	}
	if err := r.store.MarkSchedulerTaskRunning(parent, definition.ID, r.nodeID); err != nil {
		r.logf("ERROR", fmt.Sprintf("mark scheduler task %s running: %v", definition.ID, err))
		return nil
	}
	started := time.Now()
	if r.observer != nil {
		r.observer.SchedulerTaskStarted(definition.ID)
	}
	taskContext, cancel := context.WithTimeout(parent, definition.Timeout)
	err = runTask(taskContext, definition.Handler)
	cancel()
	finished := time.Now()
	if r.observer != nil {
		r.observer.SchedulerTaskFinished(definition.ID, statusForMetrics(err), finished.Sub(started), finished)
	}
	status := "success"
	if err != nil {
		if parent.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
			status = "interrupted"
		} else {
			status = "failed"
		}
	}
	retryAt, exhausted, retryErr := retryNextRun(context.Background(), r.store, definition, status, finished)
	if retryErr != nil {
		r.logf("ERROR", fmt.Sprintf("calculate scheduler task %s retry: %v", definition.ID, retryErr))
		retryAt = nil
	}
	completionErr := r.store.CompleteSchedulerTask(context.Background(), database.SchedulerRun{
		TaskID: definition.ID, Holder: r.nodeID, StartedAt: started.Unix(), FinishedAt: finished.Unix(),
		Status: status, Error: errorText(err), DurationMS: finished.Sub(started).Milliseconds(), NextRun: retryAt,
	})
	if completionErr != nil {
		r.logf("ERROR", fmt.Sprintf("complete scheduler task %s: %v", definition.ID, completionErr))
		return nil
	}
	if status == "success" && definition.OnSuccess != nil {
		definition.OnSuccess(context.Background(), finished)
	}
	if status == "failed" && retryAt == nil && definition.OnFailure != nil {
		nextRun := task.schedule.Next(finished, taskLocation(task.definition, r.location))
		definition.OnFailure(context.Background(), err, nextRun)
	}
	if status == "interrupted" {
		r.logf("DEBUG", fmt.Sprintf("scheduler task %s was interrupted", definition.ID))
	} else if err != nil {
		level := "WARN"
		if !definition.WarnOnFail && (exhausted || retryErr != nil) {
			level = "ERROR"
		}
		if retryAt != nil {
			r.logf(level, fmt.Sprintf("scheduler task %s failed; retry scheduled: %v", definition.ID, err))
		} else {
			r.logf(level, fmt.Sprintf("scheduler task %s failed: %v", definition.ID, err))
		}
	} else {
		r.logf("DEBUG", fmt.Sprintf("scheduler task %s completed", definition.ID))
	}
	return retryAt
}

func statusForMetrics(err error) string {
	if err == nil {
		return "success"
	}
	return "error"
}

func retryNextRun(ctx context.Context, store TaskStore, definition TaskDefinition, status string, finished time.Time) (*int64, bool, error) {
	if status != "failed" || !definition.RetryOnFail {
		return nil, false, nil
	}
	previousFailures, err := store.ConsecutiveSchedulerFailures(ctx, definition.ID, 3)
	if err != nil {
		return nil, false, err
	}
	if previousFailures >= 3 {
		return nil, true, nil
	}
	delay := definition.RetryDelay
	if delay <= 0 {
		delay = 5 * time.Minute
	}
	factor := time.Duration(1 << previousFailures)
	if delay > time.Duration(1<<63-1)/factor {
		return nil, false, errors.New("scheduler retry delay overflows duration")
	}
	nextRun := finished.Add(delay * factor).Unix()
	return &nextRun, false, nil
}

func taskLocation(definition TaskDefinition, fallback *time.Location) *time.Location {
	if definition.UTC {
		return time.UTC
	}
	if fallback == nil {
		return time.UTC
	}
	return fallback
}

func runTask(ctx context.Context, handler TaskHandler) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("task panic: %v", recovered)
		}
	}()
	return handler(ctx)
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (r *Runner) Stop(ctx context.Context) error {
	if ctx == nil {
		return errors.New("scheduler stop context is required")
	}
	r.mu.Lock()
	if !r.started {
		r.mu.Unlock()
		return nil
	}
	r.cancel()
	r.mu.Unlock()
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		interruptContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		interruptErr := r.store.InterruptSchedulerTasks(interruptContext, r.nodeID, time.Now().Unix())
		if interruptErr != nil {
			return errors.Join(ctx.Err(), fmt.Errorf("interrupt scheduler tasks after shutdown timeout: %w", interruptErr))
		}
		return ctx.Err()
	}
}
