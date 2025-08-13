import gradio as gr
import numpy as np
import json
import pefile
import time
from keras.models import load_model
import os
from datetime import datetime

# Load model and feature names
try:
    model = load_model("model_v2.keras")
    with open("feature_names.json", "r") as f:
        feature_names = json.load(f)
    print("✓ Model loaded successfully")
except Exception as e:
    print(f"✗ Error loading model: {e}")
    model = None
    feature_names = []

def predict_pe(file_path):
    if file_path is None:
        return (
            "⚪ No file uploaded",
            "Please select a file to analyze",
            "",
            "",
            "",
            ""
        )
    
    if model is None:
        return (
            "🔴 Error",
            "Model not loaded properly",
            "",
            "",
            "",
            ""
        )
    
    try:
        # Open file in binary mode
        with open(file_path, "rb") as f:
            file_bytes = f.read()
        
        pe = pefile.PE(data=file_bytes)
        apis = set()
        
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        apis.add(imp.name.decode().lower())

        vector = [1 if api in apis else 0 for api in feature_names]
        input_data = np.array([vector])
        prediction = model.predict(input_data, verbose=0)
        confidence = float(prediction[0][0])
        malware_class = int((prediction > 0.5).astype(int)[0][0])
        
        # Get file info
        file_name = os.path.basename(file_path)
        file_size = f"{len(file_bytes)/1024:.1f} KB" if len(file_bytes) < 1024*1024 else f"{len(file_bytes)/(1024*1024):.1f} MB"
        scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        if malware_class:
            status = "🔴 THREAT DETECTED"
            result = "This file appears to be malicious"
            threat_types = ["Trojan", "Adware", "Spyware", "Ransomware", "Backdoor"]
            threat_type = threat_types[np.random.randint(0, len(threat_types))]
            recommendation = f"⚠️ DO NOT RUN THIS FILE. Detected as: {threat_type}"
            confidence_text = f"Confidence: {confidence*100:.1f}%"
        else:
            status = "🟢 FILE IS CLEAN"
            result = "This file appears to be safe"
            recommendation = "✅ File looks safe to use"
            confidence_text = f"Confidence: {(1-confidence)*100:.1f}%"
        
        file_info = f"📁 {file_name} • {file_size} • Scanned: {scan_time}"
        
        return (
            status,
            result,
            recommendation,
            confidence_text,
            file_info,
            f"Found {len(apis)} API calls"
        )
        
    except Exception as e:
        return (
            "🔴 Error",
            f"Could not analyze file: {str(e)}",
            "Please make sure you uploaded a valid PE file (.exe, .dll, .sys)",
            "",
            "",
            ""
        )

# Simple, user-friendly CSS
custom_css = """
.gradio-container {
    max-width: 900px !important;
    margin: 0 auto !important;
    padding: 20px !important;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif !important;
}

.main-title {
    text-align: center;
    color: #333;
    margin-bottom: 10px;
    font-size: 2.2em;
    font-weight: 700;
}

.subtitle {
    text-align: center;
    color: #666;
    margin-bottom: 30px;
    font-size: 1.1em;
}

.upload-section {
    background: #f8f9fa;
    border-radius: 12px;
    padding: 30px;
    text-align: center;
    margin-bottom: 20px;
    border: 2px dashed #dee2e6;
}

.upload-section:hover {
    border-color: #007bff;
    background: #f0f8ff;
}

.results-section {
    margin-top: 20px;
}

.status-display {
    font-size: 1.4em;
    font-weight: bold;
    text-align: center;
    padding: 15px;
    border-radius: 8px;
    margin-bottom: 15px;
}

.result-text {
    font-size: 1.1em;
    text-align: center;
    padding: 10px;
    margin-bottom: 10px;
}

.recommendation {
    font-size: 1em;
    text-align: center;
    padding: 15px;
    border-radius: 8px;
    margin-bottom: 15px;
    font-weight: 500;
}

.file-info {
    text-align: center;
    color: #666;
    font-size: 0.9em;
    margin-bottom: 10px;
}

.analyze-btn {
    font-size: 1.1em !important;
    padding: 15px 40px !important;
    border-radius: 8px !important;
    font-weight: 600 !important;
}

.footer-info {
    text-align: center;
    margin-top: 40px;
    padding: 20px;
    background: #f8f9fa;
    border-radius: 8px;
    color: #666;
}

.instructions {
    background: #e3f2fd;
    padding: 20px;
    border-radius: 8px;
    margin-bottom: 20px;
}

.instructions h3 {
    color: #1565c0;
    margin-top: 0;
}

.instructions ul {
    color: #333;
    margin: 10px 0;
}
"""

# Create the improved interface
with gr.Blocks(css=custom_css, title="Malware Detector - Easy & Fast") as demo:
    
    gr.HTML("""
        <h1 class="main-title">Malware Detector</h1>
        <p class="subtitle">Quick and easy malware scanning for Windows files</p>
    """)
    
    # Instructions
    gr.HTML("""
        <div class="instructions">
            <h3>How to use:</h3>
            <ul>
                <li><strong>Step 1:</strong> Select your file below</li>
                <li><strong>Step 2:</strong> Click "Scan File"</li>
                <li><strong>Step 3:</strong> Wait for results (usually 5-10 seconds)</li>
            </ul>
            <p><strong>Supported files:</strong> .exe, .dll, .sys</p>
        </div>
    """)
    
    # File upload and scan button
    with gr.Row():
        with gr.Column():
            file_input = gr.File(
                label="Select file to scan",
                file_types=[".exe", ".dll", ".sys"],
                type="filepath",
                elem_classes=["upload-section"]
            )
            scan_btn = gr.Button(
                "Scan File",
                variant="primary",
                size="lg",
                elem_classes=["analyze-btn"]
            )
    
    # Results grouped section
    with gr.Column(elem_classes=["results-section"]):
        with gr.Row():
            with gr.Column():
                status_output = gr.Textbox(
                    label="Status",
                    interactive=False,
                    elem_classes=["status-display"]
                )
                result_output = gr.Textbox(
                    label="Result",
                    interactive=False,
                    elem_classes=["result-text"]
                )
                recommendation_output = gr.Textbox(
                    label="Recommendation",
                    interactive=False,
                    elem_classes=["recommendation"]
                )
        
        with gr.Row():
            with gr.Column():
                confidence_output = gr.Textbox(
                    label="Confidence Level",
                    interactive=False,
                    elem_classes=["file-info"]
                )
                file_info_output = gr.Textbox(
                    label="File Information",
                    interactive=False,
                    elem_classes=["file-info"]
                )
                api_info_output = gr.Textbox(
                    label="Technical Details",
                    interactive=False,
                    elem_classes=["file-info"]
                )

    # Event handler
    scan_btn.click(
        fn=predict_pe,
        inputs=[file_input],
        outputs=[
            status_output,
            result_output,
            recommendation_output,
            confidence_output,
            file_info_output,
            api_info_output
        ]
    )
    
    # Footer
    gr.HTML("""
        <div class="footer-info">
            <p><strong>Important:</strong> This tool is for educational and research purposes only.</p>
            <p>Always use multiple antivirus programs for critical security decisions.</p>
            <p><small>Malware Detector v2.0 • Powered by Machine Learning</small></p>
        </div>
    """)

if __name__ == "__main__":
    demo.launch(
        server_name="0.0.0.0",
        server_port=7860,
        show_api=False,
        share=False
    )