
from flask import Flask, render_template, jsonify

from dashboard_data import get_dashboard_data
from packet_capture import start_monitoring, stop_monitoring


app = Flask(__name__)


@app.route("/")
def home():

    return render_template("index.html")


@app.route("/api/data", methods=["GET"])
def dashboard_data():

    data = get_dashboard_data()

    return jsonify(data)


@app.route("/api/start", methods=["POST"])
def start_ids():

    started = start_monitoring()

    if started:

        return jsonify({
            "success": True,
            "message": "Network IDS monitoring started."
        })

    return jsonify({
        "success": False,
        "message": "Monitoring is already running."
    }), 409


@app.route("/api/stop", methods=["POST"])
def stop_ids():

    stopped = stop_monitoring()

    if stopped:

        return jsonify({
            "success": True,
            "message": "Network IDS monitoring stopped."
        })

    return jsonify({
        "success": False,
        "message": "Monitoring is already stopped."
    })


if __name__ == "__main__":

    print("========================================")
    print("       NETWORK IDS WEB DASHBOARD")
    print("========================================")

    print("Dashboard URL: http://127.0.0.1:5000")
    print("Starting Flask server...")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        threaded=True
    )
