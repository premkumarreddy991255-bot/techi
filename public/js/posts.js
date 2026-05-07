/**
 * posts.js – All Posts page logic
 * Handles post listing, pagination and search.
 */

(async function () {
  await initNavbar(true);

  const container  = document.getElementById('posts-container');
  const loading    = document.getElementById('posts-loading');
  const searchInput = document.getElementById('search-input');
  const clearBtn    = document.getElementById('search-clear-btn');
  const pagination  = document.getElementById('pagination-container');

  let currentPage = 1;
  let searchDebounce = null;

  // ── Initial Load ──
  await loadPosts(1);

  // ── Search ──
  searchInput.addEventListener('input', () => {
    clearTimeout(searchDebounce);
    const query = searchInput.value.trim();
    clearBtn.classList.toggle('hidden', !query);

    searchDebounce = setTimeout(async () => {
      if (query.length === 0) {
        await loadPosts(1);
      } else if (query.length >= 2) {
        await searchPostsUI(query);
      }
    }, 400);
  });

  clearBtn.addEventListener('click', async () => {
    searchInput.value = '';
    clearBtn.classList.add('hidden');
    await loadPosts(1);
  });

  // ── Load Posts ──
  async function loadPosts(page) {
    container.innerHTML = '';
    if (loading) {
      loading.className = 'loading-state';
      container.appendChild(loading);
    }
    pagination.classList.add('hidden');

    try {
      const res = await API.getPosts(page, 10);
      container.innerHTML = '';

      if (!res || !res.ok) {
        renderErrorState(container, 'Failed to load posts.');
        return;
      }

      const data = await res.json();
      renderPostList(data.posts);
      renderPagination(data.pagination);
      currentPage = page;
    } catch {
      container.innerHTML = '';
      renderErrorState(container, 'Could not connect to the server.');
    }
  }

  async function searchPostsUI(query) {
    container.innerHTML = '';
    pagination.classList.add('hidden');

    try {
      const res = await API.searchPosts(query);
      container.innerHTML = '';

      if (!res || !res.ok) {
        const data = await res?.json();
        renderErrorState(container, data?.error || 'Search failed.');
        return;
      }

      const data = await res.json();
      renderPostList(data.posts);
    } catch {
      renderErrorState(container, 'Search failed.');
    }
  }

  function renderPostList(posts) {
    if (!posts || posts.length === 0) {
      renderEmptyState(container, 'No posts found.');
      return;
    }
    posts.forEach((post) => {
      const card = createPostCard(post, false);
      container.appendChild(card);
    });
  }

  function renderPagination(pag) {
    if (!pag || pag.pages <= 1) return;
    pagination.innerHTML = '';
    pagination.classList.remove('hidden');

    for (let i = 1; i <= pag.pages; i++) {
      const btn = document.createElement('button');
      btn.className = `pagination-btn${i === pag.page ? ' active' : ''}`;
      btn.textContent = i;
      btn.addEventListener('click', () => loadPosts(i));
      pagination.appendChild(btn);
    }
  }
})();
