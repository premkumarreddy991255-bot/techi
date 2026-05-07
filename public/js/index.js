/**
 * index.js – Home page logic
 * Loads recent posts and initializes the navbar.
 */

(async function () {
  await initNavbar(true);

  const grid    = document.getElementById('home-posts-grid');
  const loading = document.getElementById('home-loading');

  try {
    const res = await API.getPosts(1, 6); // Show 6 most recent
    if (loading) loading.remove();

    if (!res || !res.ok) {
      renderErrorState(grid, 'Failed to load posts. Please try again.');
      return;
    }

    const data = await res.json();
    const posts = data.posts;

    if (!posts || posts.length === 0) {
      renderEmptyState(grid, 'No posts yet. Be the first to write one!');
      return;
    }

    posts.forEach((post) => {
      const card = createPostCard(post, false);
      grid.appendChild(card);
    });
  } catch (err) {
    if (loading) loading.remove();
    renderErrorState(grid, 'Could not connect to the server.');
  }
})();
