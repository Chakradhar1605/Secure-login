const pw = document.getElementById("pw");
pw.addEventListener("input", () => {
  const rules = [/.{8,}/, /[A-Z]/, /[a-z]/, /\d/, /[^A-Za-z0-9]/];
  const score = rules.filter(r => r.test(pw.value)).length;
  document.getElementById("meter").value = score;
  document.getElementById("hint").textContent =
    ["Very weak", "Very weak", "Weak", "Fair", "Good", "Strong"][score];
});
