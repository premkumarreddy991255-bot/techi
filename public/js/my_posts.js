/**
 * my_posts.js – My Posts page logic.
 * Handles CRUD operations for the authenticated user's posts.
 *
 * SECURITY:
 * - All form data sent to API via fetch (never as URL params).
 * - CSRF token automatically attached by api.js.
 * - IDOR protection enforced server-side; client shows only own posts.
 * - Confirmation modal prevents accidental deletes.
 */

(async function () {
  await initNavbar(true);

  const container        = document.getElementById('my-posts-container');
  const newPostBtn       = document.getElementById('new-post-btn');
  const modalOverlay     = document.getElementById('post-modal-overlay');
  const modal            = document.getElementById('post-modal');
  const modalTitle       = document.getElementById('modal-title');
  const modalCloseBtn    = document.getElementById('modal-close-btn');
  const modalCancelBtn   = document.getElementById('modal-cancel-btn');
  const postForm         = document.getElementById('post-form');
  const postFormError    = document.getElementById('post-form-error');
  const postSubmitBtn    = document.getElementById('post-submit-btn');
  const postTitleInput   = document.getElementById('post-title');
  const postContentInput = document.getElementById('post-content');

  const deleteOverlay    = document.getElementById('delete-modal-overlay');
  const deleteConfirmBtn = document.getElementById('delete-confirm-btn');
  const deleteCancelBtn  = document.getElementById('delete-cancel-btn');
  const deleteCloseBtn   = document.getElementById('delete-modal-close');

  let editingPostId  = null;
  let deletingPostId = null;

  // ── Load user's posts ──
  await loadMyPosts();

  async function loadMyPosts() {
    container.innerHTML = '';
    const loading = document.createElement('div');
    loading.className = 'loading-state';
    loading.innerHTML = '<div class="spinner"></div><p>Loading your posts...</p>';
    container.appendChild(loading);

    try {
      const res = await API.getMyPosts();
      container.innerHTML = '';

      if (!res || !res.ok) {
        renderErrorState(container, 'Failed to load your posts.');
        return;
      }

      const data = await res.json();
      if (!data.posts || data.posts.length === 0) {
        renderEmptyState(container, 'You haven\'t written any posts yet. Click "+ New Post" to get started!');
        return;
      }

      data.posts.forEach((post) => {
        const card = createPostCard(post, true);
        container.appendChild(card);
      });

      // Attach edit/delete handlers via delegation
      container.addEventListener('click', handlePostActions);
    } catch {
      container.innerHTML = '';
      renderErrorState(container, 'Could not connect to the server.');
    }
  }

  // ── Handle edit/delete button clicks ──
  function handlePostActions(e) {
    const btn = e.target.closest('[data-action]');
    if (!btn) return;

    const action = btn.getAttribute('data-action');
    const postId = parseInt(btn.getAttribute('data-post-id'));

    if (action === 'edit') openEditModal(postId);
    if (action === 'delete') openDeleteModal(postId);
  }

  // ── New Post ──
  newPostBtn.addEventListener('click', () => {
    editingPostId = null;
    modalTitle.textContent = 'New Post';
    postTitleInput.value   = '';
    postContentInput.value = '';
    postFormError.textContent = '';
    postSubmitBtn.querySelector('.btn-text').textContent = 'Publish';
    openModal();
  });

  // ── Edit Post: populate modal ──
  async function openEditModal(postId) {
    editingPostId = postId;
    modalTitle.textContent = 'Edit Post';
    postSubmitBtn.querySelector('.btn-text').textContent = 'Save Changes';
    postFormError.textContent = '';
    openModal();

    // Load post data
    const res = await API.getPostById(postId);
    if (!res || !res.ok) {
      postFormError.textContent = 'Failed to load post data.';
      return;
    }
    const data = await res.json();
    // Populate form safely using value (not innerHTML)
    postTitleInput.value   = data.post.title;
    postContentInput.value = data.post.content;
  }

  // ── Create / Update post form submit ──
  postForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    postFormError.textContent = '';
    setButtonLoading(postSubmitBtn, true);

    const title   = postTitleInput.value.trim();
    const content = postContentInput.value.trim();

    let res;
    if (editingPostId) {
      res = await API.updatePost(editingPostId, title, content);
    } else {
      res = await API.createPost(title, content);
    }

    setButtonLoading(postSubmitBtn, false);

    if (!res) return;
    const data = await res.json();

    if (!res.ok) {
      postFormError.textContent = data.error || 'Failed to save post.';
      return;
    }

    closeModal();
    await loadMyPosts();
  });

  // ── Delete confirmation ──
  function openDeleteModal(postId) {
    deletingPostId = postId;
    deleteOverlay.classList.remove('hidden');
  }

  deleteConfirmBtn.addEventListener('click', async () => {
    if (!deletingPostId) return;
    deleteConfirmBtn.disabled = true;
    deleteConfirmBtn.textContent = 'Deleting…';

    const res = await API.deletePost(deletingPostId);
    deleteConfirmBtn.disabled = false;
    deleteConfirmBtn.textContent = 'Delete';

    closeDeleteModal();
    if (res && res.ok) {
      await loadMyPosts();
    }
  });

  // ── Modal helpers ──
  function openModal() {
    modalOverlay.classList.remove('hidden');
    postTitleInput.focus();
  }

  function closeModal() {
    modalOverlay.classList.add('hidden');
    editingPostId = null;
  }

  function closeDeleteModal() {
    deleteOverlay.classList.add('hidden');
    deletingPostId = null;
  }

  modalCloseBtn.addEventListener('click', closeModal);
  modalCancelBtn.addEventListener('click', closeModal);
  deleteCancelBtn.addEventListener('click', closeDeleteModal);
  deleteCloseBtn.addEventListener('click', closeDeleteModal);

  // Close modals when clicking backdrop
  modalOverlay.addEventListener('click', (e) => {
    if (e.target === modalOverlay) closeModal();
  });
  deleteOverlay.addEventListener('click', (e) => {
    if (e.target === deleteOverlay) closeDeleteModal();
  });
})();
