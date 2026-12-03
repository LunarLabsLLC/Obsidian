const { invoke } = window.__TAURI__.core;
const form = document.getElementById("unlock");
const password = document.getElementById("password");
const status = document.getElementById("status");

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  status.textContent = "Unlocking";
  try {
    const result = await invoke("unlock", { password: password.value });
    password.value = "";
    form.hidden = true;
    status.textContent = `Unlocked in ${result.ms} ms`;
    document.getElementById("count").textContent = `${result.count} items`;
    const list = document.getElementById("items");
    for (const title of result.titles) {
      const li = document.createElement("li");
      li.textContent = title;
      list.append(li);
    }
    document.getElementById("vault").hidden = false;
  } catch (error) {
    status.textContent = String(error);
  }
});

document.getElementById("copy").addEventListener("click", () => invoke("copy_first"));
password.focus();
requestAnimationFrame(() => requestAnimationFrame(() => invoke("ready")));
