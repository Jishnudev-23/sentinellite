// Applies the saved light or dark choice before the page is drawn, so that it does not flash.
// Without a choice, the page follows the system setting.
const savedTheme = localStorage.getItem("theme");
if (savedTheme) document.documentElement.dataset.theme = savedTheme;
