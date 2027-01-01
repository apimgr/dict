'use strict';

function metaContent(name) {
  const element = document.querySelector('meta[name="' + name + '"]');
  return element ? element.content : '';
}

const recoveryStringsKey = 'dict_recovery_strings';
const recoveryFlagKey = 'dict_recovered';
const recoveryDefaults = {
  title: 'Page unavailable',
  heading: 'This page could not be restored',
  message: 'Reload the page to try again.',
  reload: 'Reload page'
};

function pageRecoveryStrings() {
  return {
    title: metaContent('offline-title') || recoveryDefaults.title,
    heading: metaContent('offline-heading') || recoveryDefaults.heading,
    message: metaContent('offline-message') || recoveryDefaults.message,
    reload: metaContent('offline-back') || recoveryDefaults.reload
  };
}

if (document.querySelector('[data-offline-fallback]')) {
  window.addEventListener('online', function () {
    window.location.reload();
  }, { once: true });
}

function storedRecoveryStrings() {
  try {
    const stored = JSON.parse(sessionStorage.getItem(recoveryStringsKey) || 'null');
    if (!stored || typeof stored !== 'object') return pageRecoveryStrings();
    return {
      title: typeof stored.title === 'string' && stored.title ? stored.title : recoveryDefaults.title,
      heading: typeof stored.heading === 'string' && stored.heading ? stored.heading : recoveryDefaults.heading,
      message: typeof stored.message === 'string' && stored.message ? stored.message : recoveryDefaults.message,
      reload: typeof stored.reload === 'string' && stored.reload ? stored.reload : recoveryDefaults.reload
    };
  } catch (_) {
    return pageRecoveryStrings();
  }
}

function showRecoveryFailure(strings) {
  document.title = strings.title;
  const main = document.createElement('main');
  const heading = document.createElement('h1');
  heading.textContent = strings.heading;
  const message = document.createElement('p');
  message.textContent = strings.message;
  const reload = document.createElement('a');
  reload.href = window.location.href;
  reload.textContent = strings.reload;
  main.append(heading, message, reload);
  document.body.replaceChildren(main);
}

function clearBrowserCachesAndWorkers() {
  const cleanup = [];
  if ('serviceWorker' in navigator) {
    cleanup.push(navigator.serviceWorker.getRegistrations().then(function (registrations) {
      return Promise.allSettled(registrations.map(function (registration) { return registration.unregister(); }));
    }).catch(function () {}));
  }
  if (window.caches && typeof window.caches.keys === 'function') {
    cleanup.push(window.caches.keys().then(function (names) {
      return Promise.allSettled(names.map(function (name) { return window.caches.delete(name); }));
    }).catch(function () {}));
  }
  return Promise.race([
    Promise.allSettled(cleanup),
    new Promise(function (resolve) { window.setTimeout(resolve, 1500); })
  ]);
}

function recoverStalledPage() {
  let recovered = false;
  try {
    recovered = sessionStorage.getItem(recoveryFlagKey) === '1';
  } catch (_) {
    showRecoveryFailure(pageRecoveryStrings());
    return;
  }
  if (recovered) {
    showRecoveryFailure(storedRecoveryStrings());
    return;
  }
  try {
    sessionStorage.setItem(recoveryStringsKey, JSON.stringify(pageRecoveryStrings()));
    sessionStorage.setItem(recoveryFlagKey, '1');
  } catch (_) {
    showRecoveryFailure(pageRecoveryStrings());
    return;
  }
  clearBrowserCachesAndWorkers().then(function () { window.location.reload(); });
}

const bootWatchdog = window.setTimeout(recoverStalledPage, 10 * 1000);
if (document.readyState === 'complete') {
  window.clearTimeout(bootWatchdog);
} else {
  window.addEventListener('load', function () { window.clearTimeout(bootWatchdog); }, { once: true });
}

function sendPagePreferences(worker) {
  const variant = metaContent('offline-variant');
  if (variant) worker.postMessage({ type: 'OFFLINE_VARIANT', variant: variant });
  const strings = {
    lang: document.documentElement.lang || 'en',
    dir: document.documentElement.dir || 'ltr',
    title: metaContent('offline-title'),
    heading: metaContent('offline-heading'),
    message: metaContent('offline-message'),
    unavailable_title: metaContent('offline-unavailable-title'),
    unavailable_heading: metaContent('offline-unavailable-heading'),
    unavailable_message: metaContent('offline-unavailable-message'),
    back: metaContent('offline-back'),
    retry: metaContent('offline-retry')
  };
  if (strings.title && strings.heading) worker.postMessage({ type: 'OFFLINE_STRINGS', strings: strings });
}

function isInstalledApp() {
  return window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
}

function hasDirtyForm() {
  return Array.from(document.forms).some(function (form) { return form.dataset.dirty === 'true'; });
}

function copyText(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    return navigator.clipboard.writeText(text);
  }
  return new Promise(function (resolve, reject) {
    const input = document.createElement('textarea');
    input.value = text;
    input.setAttribute('readonly', '');
    input.className = 'clipboard-fallback';
    document.body.append(input);
    input.select();
    const copied = document.execCommand('copy');
    input.remove();
    if (copied) resolve();
    else reject(new Error('Clipboard copy failed'));
  });
}

const toastContainer = document.getElementById('toast-container');
const toastSeconds = {
  success: Number(toastContainer?.dataset.toastDuration ?? '3'),
  info: Number(toastContainer?.dataset.toastDuration ?? '3'),
  warning: Number(toastContainer?.dataset.toastWarningDuration ?? '5'),
  error: 0
};
const TOAST_DURATIONS = Object.fromEntries(Object.entries(toastSeconds).map(function (entry) {
  return [entry[0], Number.isFinite(entry[1]) && entry[1] >= 0 ? entry[1] * 1000 : 0];
}));
const toastIcons = {success: '✓', info: 'i', warning: '⚠', error: '×'};
const toastItems = new Map();
const toastQueue = [];
let toastSequence = 0;

function toastCount() {
  return toastContainer ? toastContainer.querySelectorAll('.toast').length : 0;
}

function finishToast(item) {
  if (!item || !item.element) return;
  if (item.timer) window.clearTimeout(item.timer);
  item.element.remove();
  toastItems.delete(item.id);
  item.element = null;
  item.dismissing = false;
  promoteToasts();
}

function promoteToasts() {
  while (toastContainer && toastQueue.length > 0 && toastCount() < 5) {
    const item = toastQueue.shift();
    if (toastItems.has(item.id)) attachToast(item);
  }
}

function toastTransitionMilliseconds(element) {
  return getComputedStyle(element).transitionDuration.split(',').reduce(function (longest, value) {
    const duration = value.trim();
    const milliseconds = duration.endsWith('ms') ? Number.parseFloat(duration) : Number.parseFloat(duration) * 1000;
    return Math.max(longest, Number.isFinite(milliseconds) ? milliseconds : 0);
  }, 0);
}

function dismissToast(id) {
  const item = toastItems.get(id);
  if (!item) return;
  if (!item.element) {
    const index = toastQueue.indexOf(item);
    if (index >= 0) toastQueue.splice(index, 1);
    toastItems.delete(id);
    return;
  }
  if (item.dismissing) return;
  item.dismissing = true;
  if (item.timer) window.clearTimeout(item.timer);
  item.element.classList.add('toast-removing');
  const delay = toastTransitionMilliseconds(item.element);
  item.finishTimer = window.setTimeout(function () { finishToast(item); }, delay);
  item.element.addEventListener('transitionend', function (event) {
    if (event.target === item.element && event.propertyName === 'opacity') finishToast(item);
  }, {once: true});
}

function dismissAllToasts() {
  Array.from(toastItems.keys()).forEach(dismissToast);
}

function scheduleToastDismissal(item) {
  if (item.remaining <= 0 || !item.element || item.dismissing) return;
  item.startedAt = Date.now();
  item.timer = window.setTimeout(function () { dismissToast(item.id); }, item.remaining);
}

function attachToast(item) {
  if (!toastContainer || item.element) return;
  const toast = document.createElement('div');
  toast.className = 'toast toast-' + item.type + ' toast-entering';
  toast.dataset.toastId = item.id;
  toast.setAttribute('role', item.type === 'error' ? 'alert' : 'status');
  toast.setAttribute('aria-live', 'polite');
  toast.setAttribute('aria-atomic', 'true');

  const icon = document.createElement('span');
  icon.className = 'toast-icon';
  icon.setAttribute('aria-hidden', 'true');
  icon.textContent = toastIcons[item.type];
  const message = document.createElement('span');
  message.className = 'toast-message';
  message.textContent = item.message;
  const progress = document.createElement('span');
  progress.className = 'toast-progress';
  progress.setAttribute('aria-hidden', 'true');
  const close = document.createElement('button');
  close.className = 'toast-close';
  close.type = 'button';
  const dismissLabel = toastContainer.dataset.dismissLabel || 'Dismiss notification';
  close.setAttribute('aria-label', dismissLabel);
  close.title = dismissLabel;
  close.textContent = '×';
  close.addEventListener('click', function (event) {
    event.stopPropagation();
    dismissToast(item.id);
  });
  toast.append(icon, message, progress, close);
  toast.addEventListener('click', function (event) {
    if (!(event.target instanceof Element) || !event.target.closest('button')) dismissToast(item.id);
  });
  toast.addEventListener('pointerenter', function () {
    if (!item.timer || item.dismissing) return;
    window.clearTimeout(item.timer);
    item.timer = 0;
    item.remaining = Math.max(0, item.remaining - (Date.now() - item.startedAt));
  });
  toast.addEventListener('pointerleave', function () {
    if (!item.timer && item.remaining > 0 && !item.dismissing) scheduleToastDismissal(item);
  });
  item.element = toast;
  toastContainer.prepend(toast);
  window.requestAnimationFrame(function () { toast.classList.remove('toast-entering'); });
  scheduleToastDismissal(item);
}

function showToast(message, type) {
  if (typeof message !== 'string' || !toastContainer) return '';
  const kind = Object.prototype.hasOwnProperty.call(TOAST_DURATIONS, type) ? type : 'info';
  const id = 'toast-' + (++toastSequence);
  const item = {id: id, message: message, type: kind, remaining: TOAST_DURATIONS[kind], element: null, timer: 0, finishTimer: 0, startedAt: 0, dismissing: false};
  toastItems.set(id, item);
  if (toastCount() < 5) attachToast(item);
  else toastQueue.push(item);
  return id;
}

window.showToast = showToast;
window.dismissToast = dismissToast;
window.dismissAllToasts = dismissAllToasts;

document.addEventListener('keydown', function (event) {
  if (event.key !== 'Escape' || !toastContainer) return;
  const topmost = toastContainer.querySelector('.toast:not(.toast-removing)');
  if (topmost) dismissToast(topmost.dataset.toastId || '');
});

document.addEventListener('click', function (event) {
  if (!(event.target instanceof Element)) return;
  const trigger = event.target.closest('[data-dialog-open]');
  if (trigger) {
    const dialog = document.getElementById(trigger.dataset.dialogOpen || '');
    if (!(dialog instanceof HTMLDialogElement) || typeof dialog.showModal !== 'function') return;
    event.preventDefault();
    if (!dialog.open) {
      dialog.showModal();
      const initialFocus = dialog.querySelector('[autofocus], button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])');
      if (initialFocus instanceof HTMLElement) initialFocus.focus();
    }
    return;
  }
  const dialog = event.target.closest('dialog.modal');
  if (dialog && event.target === dialog && dialog.open && dialog.matches(':modal')) dialog.close();
});

document.addEventListener('keydown', function (event) {
  if (event.key !== 'Tab') return;
  const dialog = document.querySelector('dialog.modal:modal');
  if (!dialog) return;
  const focusable = Array.from(dialog.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')).filter(function (element) {
    return !element.hidden && element.getAttribute('aria-hidden') !== 'true';
  });
  if (focusable.length === 0) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
});

document.querySelectorAll('.owner-token-value [data-copy-target]').forEach(function (button) {
  if ((navigator.clipboard && navigator.clipboard.writeText) || document.queryCommandSupported('copy')) button.hidden = false;
});

document.addEventListener('click', function (event) {
  if (!(event.target instanceof Element)) return;
  const button = event.target.closest('[data-copy-target], [data-js-copy]');
  if (!button) return;
  const target = button.dataset.copyTarget ? document.getElementById(button.dataset.copyTarget) : null;
  const text = target ? target.textContent.trim() : button.dataset.copy;
  if (!text) return;
  const status = button.closest('.code-block')?.querySelector('[data-copy-status]');
  const feedback = document.getElementById('toast-container');
  copyText(text).then(function () {
    const message = feedback?.dataset.copySuccess || 'Copied to clipboard';
    if (status) status.textContent = message;
    button.classList.add('is-copied');
    showToast(message, 'success');
  }).catch(function () {
    const message = feedback?.dataset.copyFailure || 'Could not copy. Select the text and copy it manually.';
    if (status) status.textContent = message;
    showToast(message, 'error');
  });
});

const healthAutoRefresh = document.getElementById('health-auto-refresh');
const healthPauseButton = document.querySelector('[data-health-pause]');
if (healthAutoRefresh && healthPauseButton) {
  let countdownTemplates = {};
  try {
    countdownTemplates = JSON.parse(healthAutoRefresh.dataset.templates || '{}');
  } catch (_) {
    countdownTemplates = {};
  }
  const countdown = document.createElement('span');
  countdown.id = 'countdown';
  let remaining = 30;
  let paused = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const countdownPluralRules = new Intl.PluralRules(document.documentElement.lang || 'en');

  function renderHealthCountdown() {
    const number = new Intl.NumberFormat(document.documentElement.lang || 'en').format(remaining);
    const category = remaining === 0 && countdownTemplates.zero ? 'zero' : countdownPluralRules.select(remaining);
    const countdownTemplate = countdownTemplates[category] || countdownTemplates.other || '';
    const marker = countdownTemplate.indexOf('{count}');
    healthAutoRefresh.replaceChildren(
      document.createTextNode(marker < 0 ? countdownTemplate + ' ' : countdownTemplate.slice(0, marker)),
      countdown,
      document.createTextNode(marker < 0 ? '' : countdownTemplate.slice(marker + 7))
    );
    countdown.textContent = number;
  }

  healthPauseButton.addEventListener('click', function () {
    paused = !paused;
    healthPauseButton.setAttribute('aria-pressed', paused ? 'true' : 'false');
    healthPauseButton.textContent = paused ? healthPauseButton.dataset.resumeLabel : healthPauseButton.dataset.pauseLabel;
  });
  healthPauseButton.setAttribute('aria-pressed', paused ? 'true' : 'false');
  if (paused) {
    healthPauseButton.textContent = healthPauseButton.dataset.resumeLabel;
  }
  healthAutoRefresh.hidden = false;
  healthPauseButton.hidden = false;
  renderHealthCountdown();
  const healthRefreshTimer = window.setInterval(function () {
    if (paused) return;
    remaining -= 1;
    if (remaining <= 0) {
      window.clearInterval(healthRefreshTimer);
      window.location.reload();
      return;
    }
    renderHealthCountdown();
  }, 1000);
}

const themes = ['dark', 'light', 'auto'];
const idleButtonContents = new WeakMap();

function submitControls(form) {
  return Array.from(form.elements).filter(function (control) { return control.type === 'submit'; });
}

function controlText(control) {
  return control instanceof HTMLInputElement ? control.value : control.textContent;
}

function setFormBusy(form, busy) {
  const error = form.querySelector('[data-form-error]');
  if (busy && error) {
    error.hidden = true;
    error.textContent = '';
  }
  submitControls(form).forEach(function (control) {
    if (busy) {
      if (!Object.prototype.hasOwnProperty.call(control.dataset, 'idleText')) {
        control.dataset.idleText = controlText(control);
        if (control instanceof HTMLButtonElement) {
          idleButtonContents.set(control, Array.from(control.childNodes, function (node) { return node.cloneNode(true); }));
        }
      }
      control.style.setProperty('--btn-hold-width', control.offsetWidth + 'px');
      control.setAttribute('aria-busy', 'true');
      control.setAttribute('aria-disabled', 'true');
      if (control instanceof HTMLInputElement) {
        control.value = control.dataset.loadingText || control.dataset.idleText;
      } else if (control.dataset.loadingText) {
        control.textContent = control.dataset.loadingText;
      }
    } else {
      control.removeAttribute('aria-busy');
      control.removeAttribute('aria-disabled');
      if (Object.prototype.hasOwnProperty.call(control.dataset, 'idleText')) {
        if (control instanceof HTMLInputElement) {
          control.value = control.dataset.idleText;
        } else if (idleButtonContents.has(control)) {
          control.replaceChildren(...idleButtonContents.get(control).map(function (node) { return node.cloneNode(true); }));
        } else {
          control.textContent = control.dataset.idleText;
        }
        idleButtonContents.delete(control);
        delete control.dataset.idleText;
      }
      control.style.removeProperty('--btn-hold-width');
    }
  });
  if (busy) form.dataset.submitting = 'true';
  else delete form.dataset.submitting;
}

document.addEventListener('submit', function (event) {
  const form = event.target;
  if (!form || typeof form.querySelectorAll !== 'function') return;
  if (form.dataset.submitting === 'true') {
    event.preventDefault();
    return;
  }
  setFormBusy(form, true);
}, true);

window.addEventListener('pageshow', function (event) {
  if (event.persisted) {
    document.querySelectorAll('form[data-submitting="true"]').forEach(function (form) {
      setFormBusy(form, false);
    });
  }
});

function nextTheme(current) {
  return themes[(themes.indexOf(current) + 1) % themes.length];
}

function postConsentForm(form) {
  return fetch(form.action, {
    method: 'POST',
    body: new FormData(form),
    credentials: 'same-origin',
    headers: { Accept: 'text/html' },
    redirect: 'follow'
  });
}

document.querySelectorAll('#cookie-consent form, #cookie-preferences form[action$="/server/consent"], form[action$="/server/ccpa"]').forEach(function (form) {
  form.addEventListener('submit', function (event) {
    event.preventDefault();
    postConsentForm(form).then(function (response) {
      if (!response.ok || new URL(response.url, window.location.href).origin !== window.location.origin) {
        form.submit();
        return;
      }
      window.location.reload();
    }).catch(function () {
      form.submit();
    });
  });
});

document.querySelectorAll('.theme-toggle-form').forEach(function (form) {
  let pending = false;
  form.addEventListener('submit', async function (event) {
    event.preventDefault();
    if (pending || form.dataset.submitting !== 'true') return;

    const csrfField = form.elements.namedItem('csrf_token');
    const themeField = form.elements.namedItem('theme');
    if (!csrfField || !themeField) {
      form.submit();
      return;
    }

    const classMatch = document.documentElement.className.match(/\btheme-(dark|light|auto)\b/);
    const next = nextTheme(classMatch ? classMatch[1] : 'dark');
    themeField.value = next;
    pending = true;

    try {
      const target = new URL(form.action, window.location.href);
      if (target.origin !== window.location.origin) throw new Error('cross-origin theme form');
      const payload = new FormData();
      payload.append('csrf_token', csrfField.value);
      payload.append('theme', next);
      const response = await fetch(form.action, {
        method: 'POST',
        body: payload,
        headers: { 'X-CSRF-Token': csrfField.value },
        credentials: 'same-origin',
        redirect: 'follow'
      });
      if (!response.ok || new URL(response.url, target).origin !== window.location.origin) {
        throw new Error('theme preference request failed');
      }
      if (new URL(response.url, target).searchParams.has('consent_required')) {
        target.search = '?consent_required=1';
        window.location.assign(target.href);
        return;
      }

      document.documentElement.classList.remove(...themes.map(function (theme) { return 'theme-' + theme; }));
      document.documentElement.classList.add('theme-' + next);
      const themeButton = form.querySelector('.theme-button');
      if (themeButton) themeButton.dataset.theme = next;
      themeField.value = nextTheme(next);
      pending = false;
      setFormBusy(form, false);
    } catch (error) {
      pending = false;
      setFormBusy(form, false);
      form.submit();
    }
  });
});

document.addEventListener('input', function (event) {
  if (event.target.form) event.target.form.dataset.dirty = 'true';
});
document.addEventListener('change', function (event) {
  if (event.target.form) event.target.form.dataset.dirty = 'true';
});

let updateAccepted = false;
let reloading = false;
function reloadOnce() {
  if (reloading) return;
  reloading = true;
  window.location.reload();
}

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.addEventListener('controllerchange', function () {
    if (updateAccepted) reloadOnce();
  });

  function showUpdate(registration) {
    if (!registration.waiting) return;
    if (!isInstalledApp() && !hasDirtyForm()) {
      updateAccepted = true;
      registration.waiting.postMessage({ type: 'SKIP_WAITING' });
      setTimeout(reloadOnce, 5000);
      return;
    }
    let dock = document.getElementById('banner-dock');
    if (!dock) {
      dock = document.createElement('div');
      dock.className = 'banner-dock';
      dock.id = 'banner-dock';
      document.body.append(dock);
    }
    if (dock.querySelector('[data-update-banner]')) return;
    const banner = document.createElement('div');
    banner.className = 'status-banner status-info';
    banner.setAttribute('data-update-banner', '');
    const text = document.createElement('span');
    text.className = 'status-text';
    text.textContent = metaContent('update-available');
    const update = document.createElement('button');
    update.type = 'button';
    update.className = 'btn btn-primary btn-sm';
    update.textContent = metaContent('update-now');
    update.addEventListener('click', function () {
      updateAccepted = true;
      registration.waiting.postMessage({ type: 'SKIP_WAITING' });
      setTimeout(reloadOnce, 5000);
    });
    const later = document.createElement('button');
    later.type = 'button';
    later.className = 'btn btn-secondary btn-sm';
    later.textContent = metaContent('update-later');
    later.addEventListener('click', function () { banner.remove(); });
    banner.append(text, update, later);
    dock.append(banner);
  }

  window.addEventListener('load', async function () {
    const baseURL = document.documentElement.dataset.baseUrl || '';
    const workerRequired = document.querySelector('meta[name="service-worker"][content="required"]') !== null;
    if (!isInstalledApp() && !workerRequired) {
      await removeServiceWorkers(baseURL);
      return;
    }
    navigator.serviceWorker.register(baseURL + '/sw.js', {
      scope: baseURL + '/',
      updateViaCache: 'none'
    }).then(function (registration) {
      navigator.serviceWorker.ready.then(function (readyRegistration) {
        const workers = new Set([navigator.serviceWorker.controller, readyRegistration.active]);
        if (navigator.onLine) workers.forEach(function (worker) {
          if (worker) sendPagePreferences(worker);
        });
      });
      const checkForUpdate = function () { registration.update().catch(function () {}); };
      checkForUpdate();
      document.addEventListener('visibilitychange', function () {
        if (document.visibilityState === 'visible') checkForUpdate();
      });
      window.addEventListener('online', checkForUpdate);
      registration.addEventListener('updatefound', function () {
        const installing = registration.installing;
        if (!installing) return;
        installing.addEventListener('statechange', function () {
          if (installing.state === 'installed' && navigator.serviceWorker.controller) showUpdate(registration);
        });
      });
      if (registration.waiting && navigator.serviceWorker.controller) showUpdate(registration);
      setInterval(checkForUpdate, 60 * 60 * 1000);
    }).catch(function () {});
  });
}

function setupNavigationDrawer() {
  const checkbox = document.getElementById('nav-toggle');
  const navigation = document.getElementById('navigation');
  const panel = document.getElementById('nav-panel');
  if (!checkbox || !navigation || !panel) return;

  const root = document.documentElement;
  const desktop = window.matchMedia('(min-width: 768px)');
  let returnFocus = false;

  function updateNavigation() {
    root.classList.remove('nav-collapsed');
    const collapsed = desktop.matches && navigation.scrollWidth > navigation.clientWidth;
    if (collapsed) {
      root.classList.add('nav-collapsed');
    } else if (desktop.matches && checkbox.checked) {
      checkbox.checked = false;
      checkbox.dispatchEvent(new Event('change'));
      const firstLink = navigation.querySelector('.nav-link');
      if (firstLink) firstLink.focus();
    }
  }

  const updateDrawerFocus = function () {
    panel.inert = !checkbox.checked;
    if (checkbox.checked) {
      const closeControl = panel.querySelector('.nav-close');
      if (closeControl) closeControl.focus();
      return;
    }
    if (returnFocus) checkbox.focus();
    returnFocus = false;
  };

  checkbox.addEventListener('change', updateDrawerFocus);
  updateDrawerFocus();

  panel.addEventListener('click', function (event) {
    if (event.target instanceof Element && event.target.closest('.nav-close')) {
      returnFocus = true;
    }
  });

  const overlay = document.querySelector('.nav-overlay');
  if (overlay) {
    overlay.addEventListener('click', function () {
      returnFocus = true;
    });
  }

  document.addEventListener('focusin', function (event) {
    if (!checkbox.checked || panel.contains(event.target)) return;
    const closeControl = panel.querySelector('.nav-close');
    if (closeControl) closeControl.focus();
  });

  document.addEventListener('keydown', function (event) {
    if (!checkbox.checked) return;
    if (event.target instanceof Element && event.target.classList.contains('nav-close') && (event.key === 'Enter' || event.key === ' ')) {
      event.preventDefault();
      returnFocus = true;
      checkbox.checked = false;
      checkbox.dispatchEvent(new Event('change'));
      return;
    }
    if (event.key === 'Escape') {
      event.preventDefault();
      returnFocus = true;
      checkbox.checked = false;
      checkbox.dispatchEvent(new Event('change'));
      return;
    }

    if (event.key !== 'Tab') return;
    const focusable = Array.from(panel.querySelectorAll('a[href], button:not([disabled]), [tabindex="0"]')).filter(function (element) {
      return !element.hidden && element.getClientRects().length > 0;
    });
    if (focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  });

  window.addEventListener('resize', updateNavigation, { passive: true });
  if (typeof desktop.addEventListener === 'function') {
    desktop.addEventListener('change', updateNavigation);
  }
  updateNavigation();
}

setupNavigationDrawer();

async function removeServiceWorkers(baseURL) {
  try {
    const scopeURL = new URL((baseURL || '') + '/', window.location.origin).href;
    const registrations = await navigator.serviceWorker.getRegistrations();
    await Promise.all(registrations.filter(function (registration) {
      return registration.scope === scopeURL;
    }).map(function (registration) { return registration.unregister(); }));
    const names = await caches.keys();
    await Promise.all(names.filter(function (name) { return name.startsWith('dict-'); }).map(function (name) {
      return caches.delete(name);
    }));
  } catch (_) {}
}
