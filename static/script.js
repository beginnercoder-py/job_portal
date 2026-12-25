// Show / hide password
document.getElementById("show")?.addEventListener("change", (e) => {
  document.getElementById("password").type = e.target.checked ? "text" : "password";
});
// Ask before deleting
document.querySelectorAll("[data-confirm]").forEach((form) => {
  form.addEventListener("submit", (e) => {
    if (!confirm(form.dataset.confirm)) e.preventDefault();
  });
});