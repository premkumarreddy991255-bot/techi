/**
 * blog.js – Shared blog utilities used across multiple pages.
 *
 * Includes:
 * - Navbar setup (auth guard + logout)
 * - Post card rendering (XSS-safe, uses textContent exclusively)
 * - Post reader panel (slide-in, shows full content + comments)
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
 * Clicking the card (but not the action buttons) opens the reader panel.
 * @param {object} post
 * @param {boolean} [showActions=false] - Show edit/delete buttons.
 * @returns {HTMLElement}
 */
function createPostCard(post, showActions = false) {
  const card = document.createElement('article');
  card.className = 'post-card';
  card.setAttribute('data-post-id', post.id);

  // ── Header ──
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

  // ── Content preview ──
  const contentEl = document.createElement('p');
  contentEl.className = 'post-card-content';
  const preview = post.content.length > 200
    ? post.content.slice(0, 200) + '…'
    : post.content;
  contentEl.textContent = preview; // XSS-safe

  // ── "Read more" link ──
  const readMore = document.createElement('span');
  readMore.className = 'post-read-more';
  readMore.textContent = 'Read more →';

  card.appendChild(header);
  card.appendChild(contentEl);
  card.appendChild(readMore);

  // ── Click handler: open reader (but not for action buttons) ──
  card.addEventListener('click', (e) => {
    if (e.target.closest('[data-action]')) return; // don't open on Edit/Delete
    openPostReader(post.id);
  });
  card.style.cursor = 'pointer';

  // ── Edit/Delete actions (My Posts page only) ──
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
// Post Reader Panel
// ─────────────────────────────────────────────

/**
 * Opens the slide-in reader panel and loads a full post + comments.
 * All content rendered via textContent only (XSS-safe).
 * @param {number} postId
 */
async function openPostReader(postId) {
  const overlay = document.getElementById('reader-overlay');
  const content = document.getElementById('reader-content');
  const closeBtn = document.getElementById('reader-close-btn');

  if (!overlay || !content) return;

  // Show panel with loading state
  content.innerHTML = '';
  const spinner = document.createElement('div');
  spinner.className = 'loading-state';
  spinner.innerHTML = '<div class="spinner"></div><p>Loading post…</p>';
  content.appendChild(spinner);

  overlay.classList.remove('hidden');
  document.body.style.overflow = 'hidden';

  // Close handlers
  const close = () => {
    overlay.classList.add('hidden');
    document.body.style.overflow = '';
    closeBtn.removeEventListener('click', close);
    overlay.removeEventListener('click', onOverlayClick);
    document.removeEventListener('keydown', onEsc);
  };
  const onOverlayClick = (e) => { if (e.target === overlay) close(); };
  const onEsc = (e) => { if (e.key === 'Escape') close(); };

  closeBtn.addEventListener('click', close);
  overlay.addEventListener('click', onOverlayClick);
  document.addEventListener('keydown', onEsc);

  // Fetch post data
  try {
    const res = await API.getPostById(postId);
    if (!res || !res.ok) {
      content.innerHTML = '';
      renderErrorState(content, 'Could not load this post.');
      return;
    }

    const { post } = await res.json();
    content.innerHTML = '';
    renderReaderContent(content, post);
  } catch {
    content.innerHTML = '';
    renderErrorState(content, 'Failed to connect to the server.');
  }
}

/**
 * Renders the full post content and comments into the reader panel.
 * All user data goes through textContent — never innerHTML.
 * @param {HTMLElement} container
 * @param {object} post
 */
function renderReaderContent(container, post) {
  // ── Post header ──
  const postHeader = document.createElement('div');
  postHeader.className = 'reader-post-header';

  const title = document.createElement('h2');
  title.className = 'reader-title';
  title.textContent = post.title; // XSS-safe

  const meta = document.createElement('div');
  meta.className = 'reader-meta';

  const author = document.createElement('span');
  author.className = 'reader-author';
  author.textContent = `✍️ ${post.username || 'Unknown'}`;

  const date = document.createElement('span');
  date.className = 'reader-date';
  date.textContent = `🗓 ${API.formatDate(post.created_at)}`;

  if (post.updated_at && post.updated_at !== post.created_at) {
    const updated = document.createElement('span');
    updated.className = 'reader-updated';
    updated.textContent = `(updated ${API.formatDate(post.updated_at)})`;
    meta.appendChild(updated);
  }

  meta.appendChild(author);
  meta.appendChild(date);
  postHeader.appendChild(title);
  postHeader.appendChild(meta);

  // ── Divider ──
  const divider = document.createElement('hr');
  divider.className = 'reader-divider';

  // ── Post body ──
  // Render each paragraph separately via textContent (XSS-safe)
  const body = document.createElement('div');
  body.className = 'reader-body';

  const paragraphs = post.content.split('\n');
  paragraphs.forEach((para) => {
    const p = document.createElement('p');
    p.textContent = para; // XSS-safe
    body.appendChild(p);
  });

  // ── Comments section ──
  const commentsSection = document.createElement('div');
  commentsSection.className = 'reader-comments';

  const commentsTitle = document.createElement('h3');
  commentsTitle.className = 'reader-comments-title';
  const count = post.comments ? post.comments.length : 0;
  commentsTitle.textContent = `💬 Comments (${count})`;
  commentsSection.appendChild(commentsTitle);

  if (count > 0) {
    post.comments.forEach((comment) => {
      commentsSection.appendChild(buildCommentEl(comment));
    });
  } else {
    const noComments = document.createElement('p');
    noComments.className = 'reader-no-comments';
    noComments.textContent = 'No comments yet. Be the first!';
    commentsSection.appendChild(noComments);
  }

  // ── Add comment form (only if logged in) ──
  if (API.getAccessToken()) {
    commentsSection.appendChild(buildCommentForm(post.id, commentsSection, commentsTitle));
  }

  container.appendChild(postHeader);
  container.appendChild(divider);
  container.appendChild(body);
  container.appendChild(commentsSection);
}

/**
 * Builds a single comment DOM element (XSS-safe).
 */
function buildCommentEl(comment) {
  const el = document.createElement('div');
  el.className = 'reader-comment';

  const commentMeta = document.createElement('div');
  commentMeta.className = 'comment-meta';

  const commentAuthor = document.createElement('span');
  commentAuthor.className = 'comment-author';
  commentAuthor.textContent = comment.username || 'Unknown';

  const commentDate = document.createElement('span');
  commentDate.className = 'comment-date';
  commentDate.textContent = API.formatDate(comment.created_at);

  commentMeta.appendChild(commentAuthor);
  commentMeta.appendChild(commentDate);

  const commentBody = document.createElement('p');
  commentBody.className = 'comment-body';
  commentBody.textContent = comment.content; // XSS-safe

  el.appendChild(commentMeta);
  el.appendChild(commentBody);
  return el;
}

/**
 * Builds the add-comment form inside the reader panel.
 */
function buildCommentForm(postId, commentsSection, commentsTitle) {
  const form = document.createElement('form');
  form.className = 'comment-form';
  form.id = 'reader-comment-form';

  const label = document.createElement('label');
  label.className = 'form-label';
  label.textContent = 'Add a comment';
  label.setAttribute('for', 'comment-textarea');

  const textarea = document.createElement('textarea');
  textarea.id = 'comment-textarea';
  textarea.className = 'form-textarea comment-textarea';
  textarea.placeholder = 'Write your comment…';
  textarea.rows = 3;
  textarea.maxLength = 10000;

  const errorEl = document.createElement('div');
  errorEl.className = 'form-error';
  errorEl.id = 'comment-error';

  const submitBtn = document.createElement('button');
  submitBtn.type = 'submit';
  submitBtn.className = 'btn btn-primary btn-sm';
  submitBtn.innerHTML = '<span class="btn-text">Post Comment</span><span class="btn-spinner hidden"></span>';

  form.appendChild(label);
  form.appendChild(textarea);
  form.appendChild(errorEl);
  form.appendChild(submitBtn);

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    errorEl.textContent = '';
    const text = textarea.value.trim();
    if (!text) { errorEl.textContent = 'Comment cannot be empty.'; return; }

    setButtonLoading(submitBtn, true);

    const res = await API.addComment(postId, text);
    setButtonLoading(submitBtn, false);

    if (!res) return;
    const data = await res.json();

    if (!res.ok) {
      errorEl.textContent = data.error || 'Failed to post comment.';
      return;
    }

    // Add new comment above the form (XSS-safe)
    const newComment = buildCommentEl({
      ...data.comment,
      username: API.getCurrentUser()?.username || 'You',
    });
    form.before(newComment);
    textarea.value = '';

    // Update comment count in title
    const currentCount = commentsSection.querySelectorAll('.reader-comment').length;
    commentsTitle.textContent = `💬 Comments (${currentCount})`;

    // Remove "no comments" placeholder if present
    const placeholder = commentsSection.querySelector('.reader-no-comments');
    if (placeholder) placeholder.remove();
  });

  return form;
}

// ─────────────────────────────────────────────
// Empty / Error State Renderers
// ─────────────────────────────────────────────

function renderEmptyState(container, message) {
  container.innerHTML = '';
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
