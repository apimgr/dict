'use strict';

const CACHE_VERSION = '__ASSET_STAMP__';
const CACHE_NAME = `dict-cache-${CACHE_VERSION}`;
const NAV_TIMEOUT_MS = 8000;
const APP_BASE_PATH = new URL(self.registration.scope).pathname.replace(/\/$/, '');
const appPath = path => APP_BASE_PATH + path;
const PRECACHE_ASSETS = [appPath('/static/common.css?v=' + CACHE_VERSION), appPath('/static/components.css?v=' + CACHE_VERSION), appPath('/static/public.css?v=' + CACHE_VERSION), appPath('/static/app.js?v=' + CACHE_VERSION)];
const validVariant = value => /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value);
const offlineKey = (variant, url) => new Request(appPath(`/__offline/${variant}${url.pathname}${url.search}`));
const clientMetadataKey = (clientId, kind) => new Request(appPath('/__offline-meta/clients/' + encodeURIComponent(clientId) + '/' + kind));

function withTimeout(promise, milliseconds) {
  return new Promise(function (resolve, reject) {
    const timer = setTimeout(function () { reject(new Error('timeout')); }, milliseconds);
    promise.then(function (value) {
      clearTimeout(timer);
      resolve(value);
    }, function (error) {
      clearTimeout(timer);
      reject(error);
    });
  });
}

async function fetchNavigation(request) {
  const deadline = Date.now() + NAV_TIMEOUT_MS;
  try {
    return await withTimeout(fetch(request), NAV_TIMEOUT_MS);
  } catch (_) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new Error('navigation timeout');
    return withTimeout(fetch(request), remaining);
  }
}

async function fetchGeneratedCSS(request) {
  const cache = await caches.open(CACHE_NAME);
  try {
    const response = await fetch(request);
    if (response.ok && !response.redirected) await cache.put(request, response.clone());
    return response;
  } catch (_) {
    const cached = await cache.match(request);
    if (cached) return cached;
    return new Response('', { status: 504, statusText: 'Gateway Timeout' });
  }
}

async function currentVariant(cache, clientId) {
  if (!clientId) return '';
  const stored = await cache.match(clientMetadataKey(clientId, 'variant'));
  return stored ? stored.text() : '';
}

async function deleteOfflineCopies(cache, url) {
  const wanted = url.pathname + url.search;
  for (const request of await cache.keys()) {
    const storedURL = new URL(request.url);
    const offlinePrefix = appPath('/__offline/');
    if (!storedURL.pathname.startsWith(offlinePrefix)) continue;
    const rest = storedURL.pathname.slice(offlinePrefix.length);
    const slash = rest.indexOf('/');
    if (slash > 0 && rest.slice(slash) + storedURL.search === wanted) await cache.delete(request);
  }
}

async function offlineFallbackResponse(url, clientId) {
  const defaults = {
    lang: 'en', dir: 'ltr', title: 'Offline', heading: 'You are offline',
    message: 'This page could not be loaded. Check your connection and try again.',
    unavailable_title: 'Site unavailable', unavailable_heading: 'This page could not be loaded',
    unavailable_message: 'The site did not respond. Use the link below to retry.',
    back: 'Back to the requested page',
    retry: 'Retry this page'
  };
  let strings = defaults;
  try {
    const stored = clientId && await (await caches.open(CACHE_NAME)).match(clientMetadataKey(clientId, 'strings'));
    if (stored) strings = Object.assign({}, defaults, await stored.json());
  } catch (_) {}
  const escapeHTML = function (value) {
    return String(value).replace(/[&<>"']/g, function (character) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[character];
    });
  };
  const offline = self.navigator.onLine === false;
  const title = escapeHTML(offline ? strings.title : strings.unavailable_title);
  const heading = escapeHTML(offline ? strings.heading : strings.unavailable_heading);
  const message = escapeHTML(offline ? strings.message : strings.unavailable_message);
  const lang = escapeHTML(strings.lang);
  const dir = strings.dir === 'rtl' ? 'rtl' : 'ltr';
  const target = escapeHTML(url ? url.pathname + url.search : '/');
  const back = escapeHTML(strings.back);
  return new Response('<!doctype html><html lang="' + lang + '" dir="' + dir + '"><head>'
    + '<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
    + '<meta name="color-scheme" content="dark light">'
    + '<title>' + title + '</title></head><body><main data-offline-fallback><h1>' + heading + '</h1><p>' + message + '</p>'
    + '<p><a href="' + target + '">' + back + '</a></p><p><a href="' + target + '">' + escapeHTML(strings.retry) + '</a></p></main>'
    + '<script defer src="' + appPath('/static/app.js?v=' + CACHE_VERSION) + '"></script></body></html>',
  { status: 503, statusText: 'Service Unavailable', headers: { 'Content-Type': 'text/html; charset=utf-8' } });
}

self.addEventListener('install', function (event) {
  event.waitUntil(caches.open(CACHE_NAME).then(function (cache) { return cache.addAll(PRECACHE_ASSETS); }));
});

self.addEventListener('activate', function (event) {
  event.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (key) {
      return key.startsWith('dict-cache-') && key !== CACHE_NAME;
    }).map(function (key) { return caches.delete(key); }));
  }).then(function () { return self.clients.claim(); }));
});

self.addEventListener('message', function (event) {
  const data = event.data || {};
  const clientId = event.source && event.source.id;
  if (data.type === 'OFFLINE_VARIANT' && validVariant(data.variant || '')) {
    if (clientId) event.waitUntil(caches.open(CACHE_NAME).then(function (cache) {
      return cache.put(clientMetadataKey(clientId, 'variant'), new Response(data.variant));
    }));
  } else if (data.type === 'OFFLINE_STRINGS' && data.strings) {
    if (clientId) event.waitUntil(caches.open(CACHE_NAME).then(function (cache) {
      return cache.put(clientMetadataKey(clientId, 'strings'), new Response(JSON.stringify(data.strings), {
        headers: { 'Content-Type': 'application/json' }
      }));
    }));
  } else if (data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});

self.addEventListener('fetch', function (event) {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin || url.pathname.startsWith(appPath('/api/'))) return;
  if (request.mode === 'navigate') {
    event.respondWith(fetchNavigation(request).then(function (response) {
      const variant = response.headers.get('X-Offline-Variant') || '';
      if (response.ok && !response.redirected && response.headers.get('X-Offline-Cache') === 'public' && validVariant(variant)) {
        event.waitUntil(caches.open(CACHE_NAME).then(function (cache) {
          return cache.put(offlineKey(variant, url), response.clone());
        }));
      } else {
        event.waitUntil(caches.open(CACHE_NAME).then(function (cache) { return deleteOfflineCopies(cache, url); }));
      }
      return response;
    }).catch(async function () {
      try {
        const cache = await caches.open(CACHE_NAME);
        const variant = await currentVariant(cache, event.clientId);
        if (variant && validVariant(variant)) {
          const cached = await cache.match(offlineKey(variant, url));
          if (cached) return cached;
        }
      } catch (_) {}
      return offlineFallbackResponse(url, event.clientId);
    }).catch(function () { return offlineFallbackResponse(url, event.clientId); }));
    return;
  }
  if (url.pathname.startsWith(appPath('/static/css/'))) {
    event.respondWith(fetchGeneratedCSS(request));
    return;
  }
  if (url.pathname.startsWith(appPath('/static/'))) {
    event.respondWith(caches.open(CACHE_NAME).then(function (cache) {
      return cache.match(request).then(function (cached) {
        if (cached) return cached;
        return fetch(request).then(function (response) {
          if (response.ok && !response.redirected) event.waitUntil(cache.put(request, response.clone()));
          return response;
        });
      });
    }).catch(function () { return new Response('', { status: 504, statusText: 'Gateway Timeout' }); }));
  }
});
