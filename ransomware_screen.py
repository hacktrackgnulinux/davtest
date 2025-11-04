from textual.app import App, ComposeResult
from textual.containers import Container, Vertical, Horizontal
from textual.widgets import Static, Button, Header, Footer
from textual.binding import Binding
from datetime import datetime, timedelta

class RansomwareScreen(App):
    """A Textual app to simulate a WannaCry-style ransomware screen."""

    CSS_PATH = "ransomware_screen.tcss"
    BINDINGS = [
        Binding("ctrl+c", "quit", "Quit", show=False),
    ]

    def __init__(self):
        super().__init__()
        self.payment_deadline = datetime.now() + timedelta(days=3)
        self.deletion_deadline = datetime.now() + timedelta(days=7)

    def on_mount(self) -> None:
        """Called when the app is mounted."""
        self.set_interval(1, self.update_timers)
        self.update_timers()

    def update_timers(self) -> None:
        """Update the countdown timers."""
        now = datetime.now()

        payment_remaining = self.payment_deadline - now
        if payment_remaining.total_seconds() > 0:
            self.query_one("#payment_timer").update(f"Time Left: {str(payment_remaining).split('.')[0]}")
        else:
            self.query_one("#payment_timer").update("Time Left: 0:00:00")

        deletion_remaining = self.deletion_deadline - now
        if deletion_remaining.total_seconds() > 0:
            self.query_one("#deletion_timer").update(f"Your files will be lost on: {self.deletion_deadline.strftime('%m/%d/%Y %H:%M:%S')}")
        else:
            self.query_one("#deletion_timer").update("Your files will be lost on: DEADLINE PASSED")

    def compose(self) -> ComposeResult:
        """Create child widgets for the app."""
        yield Header(show_clock=False, name="WannaCry Ransomware Simulation")
        yield Container(
            Vertical(
                Static("Oops, your files have been encrypted!", id="title"),
                Static("What Happened to My Computer?", classes="heading"),
                Static("Your important files are encrypted. Many of your documents, photos, videos, databases and other files are no longer accessible because they have been encrypted. Maybe you are busy looking for a way to recover your files, but do not waste your time. Nobody can recover your files without our decryption service.", classes="body-text"),
                Static("Can I Recover My Files?", classes="heading"),
                Static("Sure. We guarantee that you can recover all your files safely and easily. But you have not so enough time. You can decrypt some of your files for free. Try now by clicking <Decrypt>. But if you want to decrypt all your files, you need to pay. You only have 3 days to submit the payment. After that the price will be doubled. Also, if you don't pay in 7 days, you won't be able to recover your files forever.", classes="body-text"),
                id="left-panel"
            ),
            Vertical(
                Static("Payment will be raised on", classes="timer-heading"),
                Static(id="payment_timer", classes="timer-value"),
                Static(id="deletion_timer", classes="timer-value"),
                Static("Your files will be lost forever if you don't pay in 7 days.", classes="timer-heading"),
                Static("Send $300 worth of bitcoin to this address:", classes="btc-label"),
                Static("1A2b3C4d5E6f7G8h9I0j1K2L3M4N5o6P7q", id="btc-address"),
                id="right-panel"
            )
        )
        yield Footer()

if __name__ == "__main__":
    app = RansomwareScreen()
    app.run()
