// Remplit les compteurs du menu (Réception, Envoyés, Brouillons, Corbeille).
const badges = document.querySelectorAll(".badge[data-count]");

const refreshCounts = async () => {
  try {
    const response = await fetch("/api/summary", { headers: { Accept: "application/json" } });
    if (!response.ok) return;
    const { counts } = await response.json();

    for (const badge of badges) {
      const value = counts[badge.dataset.count] || 0;
      badge.textContent = value;
      badge.hidden = value === 0;
    }
  } catch {
    // Réseau indisponible : les compteurs restent masqués.
  }
};

if (badges.length) {
  refreshCounts();
  setInterval(refreshCounts, 30000);
}
