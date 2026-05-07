/**
 * auth.js – Handles login and registration form logic.
 *
 * SECURITY:
 * - Access token stored in memory (not localStorage) to prevent XSS token theft.
 * - Refresh token is HttpOnly cookie (managed by server).
 * - Constant-time error messages prevent enumeration from the client side.
 * - textContent used exclusively for output (no innerHTML with user data).
 */

(async function () {
  const page = window.location.pathname;

  // ─────────────────────────────────────────────
  // LOGIN PAGE
  // ─────────────────────────────────────────────
  if (page.endsWith('login.html')) {
    // First, try silent refresh – if user has a valid refresh token, skip login
    const refreshed = await API.silentRefresh();
    if (refreshed) {
      window.location.href = '/html/index.html';
      return;
    }

    let pendingUserId = null;

    const loginForm     = document.getElementById('login-form');
    const totpForm      = document.getElementById('totp-form');
    const loginError    = document.getElementById('login-error');
    const totpError     = document.getElementById('totp-error');
    const loginSubmit   = document.getElementById('login-submit-btn');
    const totpSubmit    = document.getElementById('totp-submit-btn');
    const totpBackBtn   = document.getElementById('totp-back-btn');
    const togglePassBtn = document.getElementById('toggle-password-btn');
    const passwordInput = document.getElementById('password');

    // Toggle password visibility
    togglePassBtn.addEventListener('click', () => {
      const isText = passwordInput.type === 'text';
      passwordInput.type = isText ? 'password' : 'text';
      togglePassBtn.querySelector('.eye-icon').textContent = isText ? '👁' : '🙈';
    });

    // ── Step 1: Submit credentials ──
    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      loginError.textContent = '';
      setLoading(loginSubmit, true);

      const email    = document.getElementById('email').value.trim();
      const password = document.getElementById('password').value;

      const res = await API.login(email, password);
      setLoading(loginSubmit, false);

      if (!res) return;

      const data = await res.json();

      if (!res.ok) {
        loginError.textContent = data.error || 'Login failed.';
        return;
      }

      // Store pre-auth token and advance to TOTP step
      API.setAccessToken(data.preAuthToken);
      pendingUserId = data.userId;

      loginForm.classList.add('hidden');
      totpForm.classList.remove('hidden');
      document.getElementById('totp-code').focus();
    });

    // ── Step 2: Submit TOTP ──
    totpForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      totpError.textContent = '';
      setLoading(totpSubmit, true);

      const totpToken = document.getElementById('totp-code').value.trim();
      const res = await API.verifyTotp(pendingUserId, totpToken);
      setLoading(totpSubmit, false);

      if (!res) return;
      const data = await res.json();

      if (!res.ok) {
        totpError.textContent = data.error || 'Invalid code.';
        return;
      }

      // Store access token in memory and redirect
      API.setAccessToken(data.accessToken);
      API.setCurrentUser(data.user);
      await API.fetchCsrfToken();

      window.location.href = '/html/index.html';
    });

    // Back button
    totpBackBtn.addEventListener('click', () => {
      totpForm.classList.add('hidden');
      loginForm.classList.remove('hidden');
      totpError.textContent = '';
      API.clearAuth();
      pendingUserId = null;
    });
  }

  // ─────────────────────────────────────────────
  // REGISTER PAGE
  // ─────────────────────────────────────────────
  if (page.endsWith('register.html')) {
    const step1         = document.getElementById('register-step-1');
    const step2         = document.getElementById('register-step-2');
    const regForm       = document.getElementById('register-form');
    const confirmForm   = document.getElementById('confirm-totp-form');
    const regError      = document.getElementById('register-error');
    const confirmError  = document.getElementById('confirm-totp-error');
    const regSubmit     = document.getElementById('register-submit-btn');
    const confirmSubmit = document.getElementById('confirm-totp-btn');
    const toggleRegBtn  = document.getElementById('toggle-reg-password-btn');
    const regPassInput  = document.getElementById('reg-password');
    const strengthBar   = document.getElementById('password-strength');

    let registeredUserId = null;

    // Toggle password visibility
    toggleRegBtn.addEventListener('click', () => {
      const isText = regPassInput.type === 'text';
      regPassInput.type = isText ? 'password' : 'text';
      toggleRegBtn.querySelector('.eye-icon').textContent = isText ? '👁' : '🙈';
    });

    // Password strength indicator
    regPassInput.addEventListener('input', () => {
      const val = regPassInput.value;
      const strength = getPasswordStrength(val);
      strengthBar.textContent = strength.label;
      strengthBar.className = `password-strength strength-${strength.level}`;
    });

    // ── Register ──
    regForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      regError.textContent = '';
      setLoading(regSubmit, true);

      const email    = document.getElementById('reg-email').value.trim();
      const username = document.getElementById('reg-username').value.trim();
      const password = regPassInput.value;

      const res = await API.register(email, username, password);
      setLoading(regSubmit, false);

      if (!res) return;
      const data = await res.json();

      if (!res.ok) {
        regError.textContent = data.error || 'Registration failed.';
        return;
      }

      // Show QR code setup step
      registeredUserId = data.user.id;
      API.setAccessToken(null); // no auth yet

      // Safely render QR code (using img src, not innerHTML with user data)
      const qrImg = document.getElementById('qr-code-img');
      qrImg.src = data.qrCode;
      qrImg.alt = 'Two-factor authentication QR code';

      // Display TOTP secret safely using textContent
      document.getElementById('totp-secret-display').textContent = data.totpSecret;

      step1.classList.add('hidden');
      step2.classList.remove('hidden');
    });

    // ── Confirm TOTP during registration ──
    confirmForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      confirmError.textContent = '';
      setLoading(confirmSubmit, true);

      const totpToken = document.getElementById('confirm-totp').value.trim();
      const res = await API.verifyTotp(registeredUserId, totpToken);
      setLoading(confirmSubmit, false);

      if (!res) return;
      const data = await res.json();

      if (!res.ok) {
        confirmError.textContent = data.error || 'Invalid code. Please try again.';
        return;
      }

      API.setAccessToken(data.accessToken);
      API.setCurrentUser(data.user);
      await API.fetchCsrfToken();

      window.location.href = '/html/index.html';
    });
  }

  // ─────────────────────────────────────────────
  // Helpers
  // ─────────────────────────────────────────────

  function setLoading(btn, loading) {
    const text    = btn.querySelector('.btn-text');
    const spinner = btn.querySelector('.btn-spinner');
    btn.disabled  = loading;
    if (text)    text.classList.toggle('hidden', loading);
    if (spinner) spinner.classList.toggle('hidden', !loading);
  }

  function getPasswordStrength(password) {
    let score = 0;
    if (password.length >= 8)  score++;
    if (password.length >= 12) score++;
    if (/[A-Z]/.test(password)) score++;
    if (/[a-z]/.test(password)) score++;
    if (/[0-9]/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password)) score++;

    if (score <= 2) return { level: 'weak',   label: '🔴 Weak' };
    if (score <= 4) return { level: 'medium',  label: '🟡 Fair' };
    return             { level: 'strong',  label: '🟢 Strong' };
  }
})();
