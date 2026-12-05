'use strict';

function metaContent(name) {
  const element = document.querySelector('meta[name="' + name + '"]');
  return element ? element.content : '';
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
    back: metaContent('offline-back')
  };
  if (strings.title && strings.heading) worker.postMessage({ type: 'OFFLINE_STRINGS', strings: strings });
}

function isInstalledApp() {
  return window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
}

function hasDirtyForm() {
  return Array.from(document.forms).some(function (form) { return form.dataset.dirty === 'true'; });
}

const themes = ['dark', 'light', 'auto'];
const idleButtonContents = new WeakMap();
const inputBusyPresentations = new WeakMap();

function submitControls(form) {
  return Array.from(form.querySelectorAll('[type="submit"]'));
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
      control.style.minWidth = control.offsetWidth + 'px';
      control.setAttribute('aria-busy', 'true');
      control.setAttribute('aria-disabled', 'true');
      if (control instanceof HTMLInputElement) {
        const status = document.createElement('span');
        status.className = 'btn submit-input-status';
        status.setAttribute('role', 'status');
        status.setAttribute('aria-live', 'polite');
        status.setAttribute('aria-busy', 'true');
        status.textContent = control.dataset.loadingText || control.dataset.idleText;
        status.style.width = control.offsetWidth + 'px';
        inputBusyPresentations.set(control, { display: control.style.display, status: status });
        control.style.display = 'none';
        control.insertAdjacentElement('afterend', status);
      } else if (control.dataset.loadingText) {
        control.textContent = control.dataset.loadingText;
      }
    } else {
      control.removeAttribute('aria-busy');
      control.removeAttribute('aria-disabled');
      if (Object.prototype.hasOwnProperty.call(control.dataset, 'idleText')) {
        if (control instanceof HTMLInputElement) {
          const presentation = inputBusyPresentations.get(control);
          if (presentation) {
            control.style.display = presentation.display;
            presentation.status.remove();
          }
          inputBusyPresentations.delete(control);
        } else if (idleButtonContents.has(control)) {
          control.replaceChildren(...idleButtonContents.get(control).map(function (node) { return node.cloneNode(true); }));
        } else {
          control.textContent = control.dataset.idleText;
        }
        idleButtonContents.delete(control);
        delete control.dataset.idleText;
      }
      control.style.minWidth = '';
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

document.querySelectorAll('.theme-toggle-form').forEach(function (form) {
  let pending = false;
  form.addEventListener('submit', async function (event) {
    event.preventDefault();
    if (pending || form.dataset.submitting !== 'true') return;

    const themeField = form.elements.namedItem('theme');
    if (!themeField) {
      form.submit();
      return;
    }

    const classMatch = document.documentElement.className.match(/\btheme-(dark|light|auto)\b/);
    const next = nextTheme(classMatch ? classMatch[1] : 'dark');
    themeField.value = next;
    pending = true;

    try {
      const response = await fetch(form.action, {
        method: 'POST',
        body: new FormData(form),
        credentials: 'same-origin'
      });
      if (!response.ok) {
        pending = false;
        setFormBusy(form, false);
        const errorMessage = form.querySelector('[data-form-error]');
        if (errorMessage) {
          errorMessage.textContent = errorMessage.dataset.message;
          errorMessage.hidden = false;
        }
        return;
      }
      const resultPage = new DOMParser().parseFromString(await response.text(), 'text/html');
      const nextSubmitID = resultPage.querySelector('.theme-toggle-form [name="submit_id"]');
      const submitID = form.elements.namedItem('submit_id');
      if (!nextSubmitID || !submitID || !nextSubmitID.value) throw new Error('missing submit id');
      submitID.value = nextSubmitID.value;

      document.documentElement.classList.remove(...themes.map(function (theme) { return 'theme-' + theme; }));
      document.documentElement.classList.add('theme-' + next);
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

  window.addEventListener('load', function () {
    navigator.serviceWorker.register('/service-worker.js').then(function (registration) {
      navigator.serviceWorker.ready.then(function (readyRegistration) {
        const workers = new Set([navigator.serviceWorker.controller, readyRegistration.active]);
        if (navigator.onLine) workers.forEach(function (worker) {
          if (worker) sendPagePreferences(worker);
        });
      });
      registration.addEventListener('updatefound', function () {
        const installing = registration.installing;
        if (!installing) return;
        installing.addEventListener('statechange', function () {
          if (installing.state === 'installed' && navigator.serviceWorker.controller) showUpdate(registration);
        });
      });
      if (registration.waiting && navigator.serviceWorker.controller) showUpdate(registration);
      setInterval(function () { registration.update().catch(function () {}); }, 60 * 60 * 1000);
    }).catch(function () {});
  });
}
