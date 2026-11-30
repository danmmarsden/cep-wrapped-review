'use strict';

const form = document.querySelector('#unlock');
const password = document.querySelector('#password');
const status = document.querySelector('#status');
const submit = form.querySelector('button');
const decode = value => Uint8Array.from(atob(value), character => character.charCodeAt(0));
const canUnlock = window.isSecureContext && window.crypto?.subtle;

function storedKey(mode, operation) {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('cep-wrapped-review-access', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('keys');
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error('Browser storage is blocked.'));
    request.onsuccess = () => {
      const database = request.result;
      try {
        const transaction = database.transaction('keys', mode);
        const result = operation(transaction.objectStore('keys'), form.dataset.keyId);
        transaction.oncomplete = () => { database.close(); resolve(result.result); };
        transaction.onabort = () => { database.close(); reject(transaction.error); };
      } catch (error) {
        database.close();
        reject(error);
      }
    };
  });
}

async function loadReview() {
  const response = await fetch(form.dataset.review);
  if (!response.ok) throw new Error('Missing encrypted review');
  return response.json();
}

async function decryptReview(key, { iv, ciphertext }) {
  const contents = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: decode(iv) }, key, decode(ciphertext)
  );
  return new TextDecoder().decode(contents);
}

function showPassphrase(message = '') {
  form.hidden = false;
  status.textContent = message;
}

function mountReview(html) {
  const review = document.createElement('iframe');
  review.title = 'CEP Wrapped review';
  review.setAttribute('sandbox', 'allow-scripts');
  review.hidden = true;
  review.srcdoc = html;

  return new Promise((resolve, reject) => {
    function cleanup() {
      clearTimeout(timeout);
      window.removeEventListener('message', onReady);
    }
    function onReady(event) {
      if (event.source !== review.contentWindow || event.origin !== 'null' || event.data !== 'cep-review-ready') return;
      cleanup();
      form.closest('main').remove();
      review.hidden = false;
      review.focus();
      resolve();
    }
    const timeout = window.setTimeout(() => {
      cleanup();
      review.remove();
      reject(new Error('Review did not start.'));
    }, 6000);
    window.addEventListener('message', onReady);
    document.body.append(review);
  });
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  if (submit.disabled) return;
  if (!canUnlock) {
    status.textContent = 'Open this page over HTTPS to unlock the review.';
    return;
  }

  const entered = password.value;
  password.value = '';
  submit.disabled = true;
  status.textContent = 'Unlocking…';
  try {
    const review = await loadReview();
    const { salt, iterations } = review;
    const material = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(entered), 'PBKDF2', false, ['deriveKey']
    );
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: decode(salt), iterations },
      material, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
    );
    let html;
    try {
      html = await decryptReview(key, review);
    } catch {
      status.textContent = 'That passphrase did not unlock the draft.';
      return;
    }

    await storedKey('readwrite', (store, id) => store.put(key, id)).catch(() => {});
    await mountReview(html);
  } catch {
    status.textContent = 'The review could not load. Refresh the page and try again.';
  } finally {
    submit.disabled = false;
    if (password.isConnected) password.focus();
  }
});

async function openRememberedReview() {
  if (!canUnlock) return showPassphrase('Open this page over HTTPS to unlock the review.');
  const key = await storedKey('readonly', (store, id) => store.get(id)).catch(() => null);
  if (!key) return showPassphrase();

  try {
    const review = await loadReview();
    let html;
    try {
      html = await decryptReview(key, review);
    } catch {
      await storedKey('readwrite', (store, id) => store.delete(id)).catch(() => {});
      return showPassphrase();
    }
    await mountReview(html);
  } catch {
    showPassphrase('The review could not load. Refresh the page and try again.');
  }
}

openRememberedReview();
