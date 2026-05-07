/**
 * api.js – Centralised API client
 *
 * Handles:
 * - Base URL configuration
 * - Access token storage (in memory, NOT localStorage – Session Hijacking prevention)
 * - Automatic token refresh when a 403 is received
 * - CSRF token fetching and attachment on mutating requests
 * - Safe DOM manipulation utilities (XSS prevention)
 */

const API = (() => {
  const BASE = '/api';

  // Access token stored in memory only (not localStorage / sessionStorage).
  // If page is refreshed, the refresh token cookie is used to silently re-issue it.
  let _accessToken = null;
  let _csrfToken = null;
  let _currentUser = null;

  // ─────────────────────────────────────────────
  // Token Management
  // ─────────────────────────────────────────────

  function setAccessToken(token) {
    _accessToken = token;
  }

  function getAccessToken() {
    return _accessToken;
  }

  function setCurrentUser(user) {
    _currentUser = user;
  }

  function getCurrentUser() {
    return _currentUser;
  }

  function clearAuth() {
    _accessToken = null;
    _csrfToken = null;
    _currentUser = null;
  }

  // ─────────────────────────────────────────────
  // CSRF Token
  // ─────────────────────────────────────────────

  async function fetchCsrfToken() {
    try {
      const res = await fetch(`${BASE}/auth/csrf-token`, {
        headers: { Authorization: `Bearer ${_accessToken}` },
      });
      if (res.ok) {
        const data = await res.json();
        _csrfToken = data.csrfToken;
      }
    } catch (err) {
      console.warn('[CSRF] Failed to fetch CSRF token:', err.message);
    }
  }

  // ─────────────────────────────────────────────
  // Core Request Function
  // ─────────────────────────────────────────────

  async function request(endpoint, options = {}) {
    const method = (options.method || 'GET').toUpperCase();
    const headers = { 'Content-Type': 'application/json', ...options.headers };

    // Attach access token if available
    if (_accessToken) {
      headers['Authorization'] = `Bearer ${_accessToken}`;
    }

    // Attach CSRF token on mutating requests
    const mutatingMethods = ['POST', 'PUT', 'DELETE', 'PATCH'];
    if (mutatingMethods.includes(method)) {
      if (!_csrfToken) await fetchCsrfToken();
      if (_csrfToken) headers['X-CSRF-Token'] = _csrfToken;
    }

    const config = { method, headers, credentials: 'include' };
    if (options.body) config.body = JSON.stringify(options.body);

    let res = await fetch(`${BASE}${endpoint}`, config);

    // If new CSRF token returned, update it
    const newCsrf = res.headers.get('X-New-CSRF-Token');
    if (newCsrf) _csrfToken = newCsrf;

    // Handle 403 (expired access token) – try silent refresh
    if (res.status === 403 && _accessToken) {
      const refreshed = await silentRefresh();
      if (refreshed) {
        headers['Authorization'] = `Bearer ${_accessToken}`;
        if (mutatingMethods.includes(method) && _csrfToken) {
          headers['X-CSRF-Token'] = _csrfToken;
        }
        res = await fetch(`${BASE}${endpoint}`, { ...config, headers });
      } else {
        // Refresh failed – redirect to login
        redirectToLogin();
        return null;
      }
    }

    return res;
  }

  // ─────────────────────────────────────────────
  // Silent Token Refresh
  // ─────────────────────────────────────────────

  async function silentRefresh() {
    try {
      const res = await fetch(`${BASE}/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
      });
      if (res.ok) {
        const data = await res.json();
        _accessToken = data.accessToken;
        await fetchCsrfToken();
        return true;
      }
    } catch (err) {
      console.warn('[AUTH] Silent refresh failed:', err.message);
    }
    return false;
  }

  // ─────────────────────────────────────────────
  // Auth API Methods
  // ─────────────────────────────────────────────

  async function register(email, username, password) {
    return request('/auth/register', {
      method: 'POST',
      body: { email, username, password },
    });
  }

  async function login(email, password) {
    return request('/auth/login', {
      method: 'POST',
      body: { email, password },
    });
  }

  async function verifyTotp(userId, totpToken) {
    return request('/auth/verify-totp', {
      method: 'POST',
      body: { userId, totpToken },
    });
  }

  async function logout() {
    await request('/auth/logout', { method: 'POST' });
    clearAuth();
    redirectToLogin();
  }

  // ─────────────────────────────────────────────
  // Posts API Methods
  // ─────────────────────────────────────────────

  async function getPosts(page = 1, limit = 10) {
    return request(`/posts?page=${page}&limit=${limit}`);
  }

  async function searchPosts(query) {
    const encoded = encodeURIComponent(query);
    return request(`/posts/search?q=${encoded}`);
  }

  async function getPostById(id) {
    return request(`/posts/${id}`);
  }

  async function getMyPosts() {
    return request('/posts/my-posts');
  }

  async function createPost(title, content) {
    if (!_csrfToken) await fetchCsrfToken();
    return request('/posts', {
      method: 'POST',
      body: { title, content },
    });
  }

  async function updatePost(id, title, content) {
    if (!_csrfToken) await fetchCsrfToken();
    return request(`/posts/${id}`, {
      method: 'PUT',
      body: { title, content },
    });
  }

  async function deletePost(id) {
    if (!_csrfToken) await fetchCsrfToken();
    return request(`/posts/${id}`, { method: 'DELETE' });
  }

  async function addComment(postId, content) {
    if (!_csrfToken) await fetchCsrfToken();
    return request(`/posts/${postId}/comments`, {
      method: 'POST',
      body: { content },
    });
  }

  // ─────────────────────────────────────────────
  // Navigation Helpers
  // ─────────────────────────────────────────────

  function redirectToLogin() {
    window.location.href = '/html/login.html';
  }

  function requireAuth() {
    if (!_accessToken) {
      // Attempt silent refresh first
      silentRefresh().then((success) => {
        if (!success) redirectToLogin();
      });
    }
  }

  // ─────────────────────────────────────────────
  // Safe DOM Utilities (XSS Prevention)
  // ─────────────────────────────────────────────

  /**
   * Sets textContent on an element safely (no innerHTML).
   * @param {string} selector
   * @param {string} text
   */
  function safeSetText(selector, text) {
    const el = document.querySelector(selector);
    if (el) el.textContent = text;
  }

  /**
   * Creates an element and sets its text content safely.
   * @param {string} tag
   * @param {string} text
   * @param {string} [className]
   */
  function createSafeElement(tag, text, className) {
    const el = document.createElement(tag);
    el.textContent = text; // Safe: no HTML parsing
    if (className) el.className = className;
    return el;
  }

  /**
   * Formats an ISO date string for display.
   * @param {string} isoString
   * @returns {string}
   */
  function formatDate(isoString) {
    return new Date(isoString).toLocaleDateString('en-GB', {
      day: 'numeric', month: 'short', year: 'numeric',
      hour: '2-digit', minute: '2-digit',
    });
  }

  return {
    // Auth
    setAccessToken, getAccessToken, setCurrentUser, getCurrentUser, clearAuth,
    register, login, verifyTotp, logout, silentRefresh, requireAuth, fetchCsrfToken,
    // Posts
    getPosts, searchPosts, getPostById, getMyPosts,
    createPost, updatePost, deletePost, addComment,
    // Helpers
    safeSetText, createSafeElement, formatDate,
    redirectToLogin,
  };
})();
