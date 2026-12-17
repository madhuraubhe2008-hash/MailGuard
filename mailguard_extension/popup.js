const statusTitle = document.getElementById("status-title");
const statusDescription = document.getElementById("status-description");
const statusDot = document.querySelector(".status-dot");
const checkButton = document.getElementById("check-button");

async function checkBackend() {
    statusTitle.textContent = "Checking backend...";
    statusDescription.textContent =
        "Connecting to your local MailGuard server.";

    statusDot.className = "status-dot";
    checkButton.disabled = true;

    try {
        const response = await fetch(
            "http://127.0.0.1:5000/",
            { method: "GET" }
        );

        if (!response.ok) {
            throw new Error("Backend returned an error.");
        }

        statusTitle.textContent = "Backend connected";
        statusDescription.textContent =
            "Your MailGuard Flask server is responding.";

        statusDot.className = "status-dot online";

    } catch (error) {
        statusTitle.textContent = "Backend unavailable";
        statusDescription.textContent =
            "Start your Flask server using python app.py.";

        statusDot.className = "status-dot offline";

    } finally {
        checkButton.disabled = false;
    }
}

checkButton.addEventListener("click", checkBackend);

checkBackend();