/**
 * blog.js – Shared blog utilities used across multiple pages.
 *
 * Includes:
 * - Navbar setup (auth guard + logout)
 * - Post card rendering (XSS-safe, uses textContent exclusively)
 * - Shared UI helpers
 */

// ─────────────────────────────────────────────
// Navbar Initialization
// ─────────────────────────────────────────────

/**
 * Initializes the navbar: attaches logout handler, shows username.
 * If no valid session, redirects to login.
 * @param {boolean} requireLogin - If true, enforce authentication.
 */
async function initNavbar(requireLogin = true) {
  const logoutBtn   = document.getElementById('logout-btn');
  const navUsername = document.getElementById('nav-username');

  // Try to get user info from in-memory state
  let user = API.getCurrentUser();

  // If no in-memory token, attempt silent refresh
  if (!API.getAccessToken()) {
    const refreshed = await API.silentRefresh();
    if (!refreshed && requireLogin) {
      API.redirectToLogin();
      return;
    }
    user = API.getCurrentUser();
  }

  // Show username in navbar safely
  if (navUsername && user) {
    navUsername.textContent = `👤 ${user.username}`;
  }

  // Logout
  if (logoutBtn) {
    logoutBtn.addEventListener('click', async () => {
      await API.logout();
    });
  }
}

// ─────────────────────────────────────────────
// Post Card Factory (XSS-Safe)
// ─────────────────────────────────────────────

/**
 * Creates a post card element using only safe DOM methods.
 * No innerHTML with user-provided data is ever used.
 * @param {object} post
 * @param {boolean} [showActions=false] - Show edit/delete buttons.
 * @returns {HTMLElement}
 */
function createPostCard(post, showActions = false) {
  const card = document.createElement('article');
  card.className = 'post-card';
  card.setAttribute('data-post-id', post.id);

  // Header
  const header = document.createElement('div');
  header.className = 'post-card-header';

  const title = document.createElement('h3');
  title.className = 'post-card-title';
  title.textContent = post.title; // XSS-safe

  const meta = document.createElement('div');
  meta.className = 'post-card-meta';

  const author = document.createElement('span');
  author.className = 'post-author';
  author.textContent = `By ${post.username || 'Unknown'}`;

  const date = document.createElement('span');
  date.className = 'post-date';
  date.textContent = API.formatDate(post.created_at);

  meta.appendChild(author);
  meta.appendChild(date);

  header.appendChild(title);
  header.appendChild(meta);

  // Content preview
  const contentEl = document.createElement('p');
  contentEl.className = 'post-card-content';
  // Show first 200 characters of content, all via textContent (XSS-safe)
  const preview = post.content.length > 200
    ? post.content.slice(0, 200) + '…'
    : post.content;
  contentEl.textContent = preview;

  card.appendChild(header);
  card.appendChild(contentEl);

  // Edit/Delete actions (only on My Posts page)
  if (showActions) {
    const actions = document.createElement('div');
    actions.className = 'post-card-actions';

    const editBtn = document.createElement('button');
    editBtn.className = 'btn btn-sm btn-outline';
    editBtn.textContent = 'Edit';
    editBtn.setAttribute('data-action', 'edit');
    editBtn.setAttribute('data-post-id', post.id);

    const deleteBtn = document.createElement('button');
    deleteBtn.className = 'btn btn-sm btn-danger';
    deleteBtn.textContent = 'Delete';
    deleteBtn.setAttribute('data-action', 'delete');
    deleteBtn.setAttribute('data-post-id', post.id);

    actions.appendChild(editBtn);
    actions.appendChild(deleteBtn);
    card.appendChild(actions);
  }

  return card;
}

// ─────────────────────────────────────────────
// Empty / Error State Renderers
// ─────────────────────────────────────────────

function renderEmptyState(container, message) {
  container.innerHTML = ''; // safe – not user data
  const empty = document.createElement('div');
  empty.className = 'empty-state';
  const icon = document.createElement('div');
  icon.className = 'empty-icon';
  icon.textContent = '📭';
  const msg = document.createElement('p');
  msg.textContent = message;
  empty.appendChild(icon);
  empty.appendChild(msg);
  container.appendChild(empty);
}

function renderErrorState(container, message) {
  container.innerHTML = '';
  const errEl = document.createElement('div');
  errEl.className = 'error-state';
  const msg = document.createElement('p');
  msg.textContent = message;
  errEl.appendChild(msg);
  container.appendChild(errEl);
}

// ─────────────────────────────────────────────
// Loading toggle
// ─────────────────────────────────────────────

function setButtonLoading(btn, loading) {
  const text    = btn.querySelector('.btn-text');
  const spinner = btn.querySelector('.btn-spinner');
  btn.disabled  = loading;
  if (text)    text.classList.toggle('hidden', loading);
  if (spinner) spinner.classList.toggle('hidden', !loading);
}
