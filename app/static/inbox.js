// Filtre les messages affichés par expéditeur, sujet ou contenu.
const search = document.getElementById("search");

if (search) {
  const items = [...document.querySelectorAll(".mail-list li")];
  const noResult = document.getElementById("no-result");

  const filter = () => {
    const query = search.value.trim().toLowerCase();
    let visible = 0;

    for (const item of items) {
      item.hidden = !item.textContent.toLowerCase().includes(query);
      if (!item.hidden) visible += 1;
    }

    noResult.hidden = visible > 0;
  };

  search.addEventListener("input", filter);
  filter();
}
