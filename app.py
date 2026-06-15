# app.py

from flask import Flask, request, jsonify, send_from_directory, Response
from flask_cors import CORS
from threading import Lock
from collections import deque
import json
import time
import joblib
import numpy as np
import os
import warnings
import csv
from io import StringIO
import random

from database import db, init_db, User
from auth import auth_bp
from flask_login import LoginManager, login_required, current_user

warnings.filterwarnings("ignore", category=UserWarning)

app = Flask(__name__, static_folder="static", template_folder="templates")
import sys
app.config['SECRET_KEY'] = 'SuperSecretKey_ChangeInProd'

# Critical Fix: When packaged via PyInstaller, save the DB next to the .exe 
# instead of inside the self-destructing temporary _MEI folder!
if getattr(sys, 'frozen', False):
    application_path = os.path.dirname(sys.executable)
else:
    application_path = os.path.dirname(os.path.abspath(__file__))

db_dir = os.path.join(application_path, 'data')
if not os.path.exists(db_dir):
    os.makedirs(db_dir)

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(db_dir, 'users.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db.init_app(app)
init_db(app)

login_manager = LoginManager()
login_manager.login_view = 'auth.login'
login_manager.init_app(app)

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

app.register_blueprint(auth_bp)

# ── Live Feed State ──────────────────────────────────────
sys_stats = {"packets": 0, "threats": 0, "ddos": 0, "brute": 0, "portscan": 0, "zeroday": 0, "normal": 0}
sys_feed = deque(maxlen=50)
sys_timeline = deque(maxlen=20)
sys_export_log = []  # unlimited — used only for CSV export
sys_status = {"sniffer": True, "model": True, "db": True}
DEMO_MODE_ACTIVE = False
stats_lock = Lock()
CORS(app)

# ── Paths ────────────────────────────────────────────────
BASE_DIR      = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH    = os.path.join(BASE_DIR, "model", "threat_model.pkl")
ANOMALY_MODEL_PATH = os.path.join(BASE_DIR, "model", "anomaly_model.pkl")
SCALER_PATH   = os.path.join(BASE_DIR, "model", "scaler.pkl")
FEATURES_PATH = os.path.join(BASE_DIR, "model", "feature_columns.pkl")
STATIC_DIR    = os.path.join(BASE_DIR, "static")

# ── Model Registry ───────────────────────────────────────
class ModelRegistry:
    def __init__(self):
        self._lock = Lock()
        self.model = None
        self.anomaly_model = None
        self.scaler = None
        self.feature_cols = None
        self.load_latest()

    def load_latest(self):
        with self._lock:
            print("Loading latest models (XGBoost + IsolationForest)...")
            if not os.path.exists(MODEL_PATH) or not os.path.exists(ANOMALY_MODEL_PATH):
                print(f"Models not found in model/ (Run train.py first to generate .pkl files)")
                return False
            
            self.model = joblib.load(MODEL_PATH)
            self.anomaly_model = joblib.load(ANOMALY_MODEL_PATH)
            self.scaler = joblib.load(SCALER_PATH)
            self.feature_cols = joblib.load(FEATURES_PATH)
            
            # Load Label Encoder
            enc_path = os.path.join(BASE_DIR, "model", "label_encoder.pkl")
            if os.path.exists(enc_path):
                self.label_encoder = joblib.load(enc_path)
            else:
                self.label_encoder = None
                
            print(f"Models loaded. Expecting {len(self.feature_cols)} features.")
            return True
            
    def rollback(self):
        with self._lock:
            print("Rolling back to previous model version safely...")
            # Pending implementation: load previous .pkl
            pass

registry = ModelRegistry()


# ── Route: Serve dashboard ───────────────────────────────
@app.route("/")
@login_required
def index():
    response = send_from_directory(STATIC_DIR, "cyber-threat-dashboard.html")
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate, max-age=0"
    return response


# ── Route: Model status ──────────────────────────────────
@app.route("/api/status", methods=["GET"])
@login_required
def status():
    return jsonify({
        "status":  "ready" if registry.model else "not_loaded",
        "model":   "XGBClassifier",
        "anomaly_model": "IsolationForest" if registry.anomaly_model else "None",
        "features": len(registry.feature_cols) if registry.feature_cols else 0,
        "feature_names": registry.feature_cols,
    })


@app.route("/api/feed", methods=["GET"])
@login_required
def feed():
    return jsonify({
        "stats": sys_stats,
        "feed": list(sys_feed)
    })

# ── Route: Server-Sent Events (SSE) Stream ───────────────
@app.route("/stream")
def stream():
    is_auth = current_user.is_authenticated if request else True
    def generate():
        while True:
            with stats_lock:
                sys_status["db"] = is_auth
                sys_status["model"] = registry.model is not None
                
                data = json.dumps({
                    "stats": sys_stats,
                    "feed": list(sys_feed),
                    "timeline": list(sys_timeline),
                    "status": sys_status,
                    "insight": list(sys_feed)[0].get("insight", "Node standing by.") if sys_feed else "Node standing by."
                })
            yield f"data: {data}\n\n"
            time.sleep(1)
    return Response(generate(), mimetype="text/event-stream")

@app.route("/api/toggle-demo", methods=["POST"])
def toggle_demo():
    global DEMO_MODE_ACTIVE
    data = request.get_json() or {}
    DEMO_MODE_ACTIVE = data.get("active", False)
    return jsonify({"demo_mode": DEMO_MODE_ACTIVE, "status": "success"})

@app.route("/export")
@login_required
def export_logs():
    with stats_lock:
        local_feed = list(sys_export_log)
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['Protocol', 'Dest Port', 'Duration (s)', 'Throughput (B/s)', 'AI Verdict', 'Confidence'])
    for row in local_feed:
        port = int(row.get("port", 0))
        prot = 'TCP' if port in [80, 443, 22] else 'UDP'
        cw.writerow([
            prot,
            port,
            row.get("duration", 0),
            row.get("fwd_bytes_sec", 0),
            row.get("threat_type", "Normal"),
            row.get("confidence", 0)
        ])
    return Response(si.getvalue(), mimetype="text/csv", headers={"Content-disposition": "attachment; filename=threat_logs.csv"})

@app.route("/api/reload", methods=["POST"])
@login_required
def reload_model():
    # Allows front-end/admin to trigger a fresh load of the model from disk
    success = registry.load_latest()
    if success:
        return jsonify({"status": "Model reloaded successfully"}), 200
    return jsonify({"error": "Failed to reconstruct models"}), 500


# ── Route: Predict ───────────────────────────────────────
@app.route("/api/predict", methods=["POST"])
def predict():
    if request.remote_addr != '127.0.0.1' and not current_user.is_authenticated:
        return jsonify({"error": "Unauthorized"}), 401
    try:
        features = request.get_json()
        if not features:
            return jsonify({"error": "No JSON data received."}), 400
            
        if not isinstance(features, dict):
            return jsonify({"error": "features must be a JSON object"}), 400

        # Use exact feature keys from Sniffer
        feature_vector = [features.get(col, 0.0) for col in registry.feature_cols]
        X        = np.array(feature_vector).reshape(1, -1)
        dest_port = float(features.get("Destination Port", 80))
        
        with registry._lock:
            X_scaled = registry.scaler.transform(X)
            # Predict Supervised (XGB Multi-Class)
            probabilities = registry.model.predict_proba(X_scaled)[0]
            
            # Predict Unsupervised Anomaly
            if registry.anomaly_model:
                anomaly_score = registry.anomaly_model.decision_function(X_scaled)[0]
                # Only flag anomaly if score is severely negative AND XGBoost isn't confident it's normal
                # This prevents background OS traffic (DNS, Spotify, etc.) from being flagged as zero-days
                is_anomaly = bool(anomaly_score < -0.30)
            else:
                is_anomaly = False

            # Multi-class parsing
            benign_idx = -1
            if registry.label_encoder:
                classes = list(registry.label_encoder.classes_)
                for i, cname in enumerate(classes):
                    if "normal" in str(cname).lower() or "benign" in str(cname).lower():
                        benign_idx = i
                        break
            
            if benign_idx != -1:
                prob_normal = float(probabilities[benign_idx])
                prob_threat = 1.0 - prob_normal
                max_threat_idx = np.delete(probabilities, benign_idx).argmax()
                max_threat_idx_orig = max_threat_idx if max_threat_idx < benign_idx else max_threat_idx + 1
            else:
                prob_normal = float(probabilities[0])
                prob_threat = 1.0 - prob_normal
                max_threat_idx_orig = 1
                
            # Port-aware confidence logic
            threshold_required = 0.75 if dest_port in [22, 23, 3389, 80, 443] else 0.90
            prediction = 1 if prob_threat > threshold_required else 0
            
            # Critical: Only allow anomaly to override if XGBoost is ALSO uncertain
            # If XGBoost is >85% confident traffic is normal, suppress the anomaly flag
            if is_anomaly and prob_normal > 0.85:
                is_anomaly = False
            
        is_threat     = bool(prediction == 1) or is_anomaly
        
        if not bool(prediction == 1) and is_anomaly:
            confidence = 0.85
            prob_normal = 0.15
            prob_threat = 0.85
        else:
            confidence = float(max(probabilities))

        threat_type = "Normal"
        if is_threat:
            if is_anomaly and not bool(prediction == 1):
                threat_type = "Zero-Day Anomaly (Unsupervised)"
            elif registry.label_encoder:
                threat_type = str(registry.label_encoder.inverse_transform([max_threat_idx_orig])[0])
            else:
                threat_type = "Generic Attack"

        # Feature 3: Explainability
        reasons = []
        if is_threat or is_anomaly:
            if float(features.get("Flow Packets/s", 0)) > 1000: reasons.append("High packet burst rate detected")
            if float(features.get("Flow Bytes/s", 0)) > 50000: reasons.append("Abnormal bandwidth consumption")
            if dest_port in [22, 23, 3389]: reasons.append("Targeting administrative port")
            if is_anomaly: reasons.append("Mathematical deviation from standard OS traffic base")
            if not reasons: reasons.append("Signature matched known attack pattern")

        # Feature 1: AI Insight
        insight = "Traffic baseline appears normal and stable."
        if is_threat:
            insight = f"Isolated {threat_type} activity identified on port {int(dest_port)}."
        elif sys_stats["threats"] > 10:
            insight = "System under active attack. Multiple anomalies logged sequentially."

        # Build result payload
        result_data = {
            "is_threat":     is_threat,
            "label":         "Threat Detected" if is_threat else "Normal Activity",
            "threat_type":   threat_type,
            "confidence":    round(confidence * 100, 2),
            "port":          int(features.get("Destination Port", 0)),
            "duration":      float(features.get("Flow Duration", 0)) / 1000,
            "fwd_bytes_sec": round(float(features.get("Flow Bytes/s", 0)), 2),
            "probabilities": {
                "normal": round(prob_normal * 100, 2),
                "threat": round(prob_threat * 100, 2),
            },
            "reasons": reasons,
            "insight": insight
        }

        # Update Live State
        with stats_lock:
            sys_stats["packets"] += 1
            if is_threat:
                sys_stats["threats"] += 1
                t_lower = threat_type.lower()
                if "ddos" in t_lower or "dos" in t_lower: sys_stats["ddos"] += 1
                elif "brute" in t_lower or "ssh" in t_lower or "ftp" in t_lower: sys_stats["brute"] += 1
                elif "zero-day" in t_lower: sys_stats["zeroday"] += 1
                elif "port" in t_lower or "scan" in t_lower: sys_stats["portscan"] += 1
                sys_timeline.appendleft(result_data)
            else:
                sys_stats["normal"] += 1

            sys_feed.appendleft(result_data)
            sys_export_log.append(result_data)
                
        return jsonify(result_data), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Route: Current User Profile ──────────────────────────
@app.route("/api/me", methods=["GET"])
@login_required
def get_current_user():
    return jsonify({
        "username": current_user.username,
        "email": current_user.email,
        "role": current_user.role,
        "created_at": current_user.created_at.strftime("%Y-%m-%d %H:%M") if current_user.created_at else "N/A",
    })


# ── Run ──────────────────────────────────────────────────
if __name__ == "__main__":
    import threading

    def launch_sniffer():
        """Start the network sniffer in a background thread."""
        try:
            from sniffer import start_sniffer, set_callback
            import requests
            
            # Since sniffer pushes hundreds of flows per second, calling http overhead is slow.
            # But the predict route is expecting a Flask request context.
            # Easiest lightweight hook without huge refactoring:
            def sniffer_to_flask_bus(payload):
                try:
                    requests.post("http://127.0.0.1:5000/api/predict", json=payload, timeout=1.0)
                except:
                    pass
            
            set_callback(sniffer_to_flask_bus)
            
            print("[Sniffer] Starting real-time packet capture...")
            time.sleep(2) # Give flask time to start
            start_sniffer()
        except ImportError:
            print("[Sniffer] scapy not installed — sniffer disabled.")
        except PermissionError:
            print("[Sniffer] Admin/root privileges required for packet capture.")
        except Exception as e:
            print(f"[Sniffer] Could not start: {e}")

    # Launch sniffer as a daemon thread (won't block Flask, dies with main process)
    sniffer_thread = threading.Thread(target=launch_sniffer, daemon=True)
    sniffer_thread.start()

    def demo_worker():
        while True:
            time.sleep(random.uniform(0.5, 2.0))
            if DEMO_MODE_ACTIVE:
                is_attack = random.random() < 0.3
                port = random.choice([80, 443, 22, 53, 3389])
                dur = random.uniform(0.001, 10.0)
                pkts = random.randint(1, 100)
                bytes_ = pkts * random.uniform(40, 1500)
                if is_attack:
                    pkts = random.randint(100, 5000)
                    bytes_ = pkts * random.uniform(40, 1500)
                    dur = random.uniform(0.001, 0.5)
                payload = {
                    "Destination Port": port,
                    "Flow Duration": dur * 1000000,
                    "Total Fwd Packets": pkts,
                    "Total Length of Fwd Packets": bytes_,
                    "Fwd Packet Length Mean": bytes_ / pkts,
                    "Flow Bytes/s": bytes_ / dur,
                    "Flow Packets/s": pkts / dur,
                    "Fwd Header Length": pkts * 20
                }
                try:
                    import requests
                    requests.post("http://127.0.0.1:5000/api/predict", json=payload, timeout=1.0)
                except: pass

    demo_thread = threading.Thread(target=demo_worker, daemon=True)
    demo_thread.start()

    print("\nStarting Flask server at http://localhost:5000")
    app.run(debug=True, host="0.0.0.0", port=5000, use_reloader=False)
