const messageBox = document.getElementById("message");
const charCount = document.getElementById("char-count");

if (messageBox) {
    messageBox.addEventListener("input", function () {
        charCount.textContent = `${messageBox.value.length} characters`;
    });
}
