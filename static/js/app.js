// ProductSure global UI helpers
document.addEventListener("DOMContentLoaded", function () {
  // Auto-dismiss info/success flash alerts after 8 seconds
  document.querySelectorAll(".alert.auto-dismiss").forEach(function (el) {
    setTimeout(function () {
      try {
        const bsAlert = bootstrap.Alert.getOrCreateInstance(el);
        bsAlert.close();
      } catch (e) {}
    }, 8000);
  });

  // Role tab toggle on common login page
  const roleButtons = document.querySelectorAll("[data-role-choice]");
  const roleInput = document.getElementById("login-role-input");
  if (roleButtons.length && roleInput) {
    roleButtons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const chosen = btn.getAttribute("data-role-choice");
        roleInput.value = chosen;
        roleButtons.forEach(function (b) {
          b.classList.remove("btn-ps-primary", "active");
          b.classList.add("btn-outline-secondary");
        });
        btn.classList.remove("btn-outline-secondary");
        btn.classList.add("btn-ps-primary", "active");
      });
    });
  }
});

function getCsrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute("content") : "";
}
