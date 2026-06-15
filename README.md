# AI Cyber Threat Alert System

Welcome to the **AI Cyber Threat Alert System**! This is a comprehensive, production-grade hybrid-architecture application designed to detect and alert on cyber threats in real-time. It combines Rule-Based analysis, Machine Learning, and Risk Scoring to provide accurate and explainable threat detection.

## Features

- **Hybrid Threat Detection**: Combines traditional Rule-Based detection with advanced Machine Learning algorithms (XGBoost + Isolation Forest) for multi-class threat identification.
- **Explainable AI (XAI)**: Provides transparent, natural-language explanations for threat detections, making it easier for security teams to understand and act on alerts.
- **Real-Time Packet Sniffing**: Integrates live network traffic analysis to instantly spot anomalies and malicious behavior.
- **Desktop Application**: A native Windows desktop application built with PyQt6 and Electron, ensuring offline capabilities and a robust user experience.
- **Risk Scoring**: Implements a comprehensive risk scoring system to prioritize threats based on their severity.
- **Authentication**: Secure local authentication system.

## Project Structure

- `app.py`: Main application entry point.
- `auth.py`: Authentication and user session management.
- `database.py`: Database connection and operations.
- `sniffer.py`: Real-time network packet capture and analysis module.
- `desktop-wrapper/`: Electron desktop application wrapper.
- `model/`: Contains trained Machine Learning models (e.g., Anomaly Model, Threat Model, Scaler, Label Encoder).
- `static/` & `templates/`: UI assets, styles, scripts, and HTML templates for the dashboard.
- `DOCUMENTATION/`: Contains detailed project reports and architectural workflows.

## Prerequisites

- Python 3.8+
- Node.js (for the Electron wrapper)
- Pip (Python package manager)

## Installation

1. **Clone the repository**:
   ```bash
   git clone https://github.com/Hemant4true/Ai-cyber-threat-alert.git
   cd Ai-cyber-threat-alert
   ```

2. **Install Python Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Install Desktop Wrapper Dependencies** (if building the desktop app):
   ```bash
   cd desktop-wrapper
   npm install
   cd ..
   ```

## Usage

1. Start the core backend and dashboard:
   ```bash
   python app.py
   ```
2. For the desktop application, you can run the Electron wrapper or PyQt6 interface as specified in the specific component documentation.

## Documentation
For more in-depth architectural details, refer to the documents in the `DOCUMENTATION` folder, including the Expanded Project Report, PDF architecture diagram, and presentation slides.

## Contributing
Contributions, issues, and feature requests are welcome. Feel free to check the issues page if you want to contribute.

## License
This project is licensed under the MIT License.
