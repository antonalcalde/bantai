import gradio as gr
import numpy as np
import json
import pefile
from keras.models import load_model
import os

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
        return {
            "status": "No file uploaded",
            "result": "Please select a file to scan",
            "confidence": "",
            "status_style": "error-status"
        }
    
    if model is None:
        return {
            "status": "Error",
            "result": "Model not loaded properly",
            "confidence": "",
            "status_style": "error-status"
        }
    
    try:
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
        
        if malware_class:
            return {
                "status": "THREAT DETECTED",
                "result": "This file appears to be malicious",
                "confidence": f"Confidence: {confidence*100:.1f}%",
                "status_style": "threat-detected"
            }
        else:
            return {
                "status": "FILE IS CLEAN",
                "result": "This file appears to be safe",
                "confidence": f"Confidence: {(1-confidence)*100:.1f}%",
                "status_style": "file-clean"
            }
        
    except Exception as e:
        return {
            "status": "Error",
            "result": "Could not analyze file. Make sure it's a valid Windows executable (.exe, .dll, .sys).",
            "confidence": "",
            "status_style": "error-status"
        }

# CSS for clean, fixed two-column layout
custom_css = """
.gradio-container {
    max-width: 900px !important;
    margin: 0 auto !important;
    padding: 30px !important;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif !important;
}

.main-title {
    text-align: center;
    color: #222;
    margin-bottom: 15px;
    font-size: 2em;
    font-weight: 700;
}

.subtitle {
    text-align: center;
    color: #555;
    margin-bottom: 30px;
    font-size: 1.05em;
}

.gr-row {
    width: 100% !important;
    margin: 0 !important;
    gap: 30px;
}

.gr-column {
    width: 50% !important;
    min-width: 300px;
}

.upload-section {
    background: #f0f0f0;
    border-radius: 12px;
    padding: 25px;
    text-align: center;
    border: 2px dashed #ccc;
}

.upload-section:hover {
    border-color: #007bff;
    background: #e6f0ff;
}

.status-display {
    font-size: 1.5em;
    font-weight: bold;
    padding: 15px;
    border-radius: 8px;
    min-height: 60px;
    margin-bottom: 15px;
    text-align: center;
}

.result-text, .confidence-text {
    font-size: 1.1em;
    padding: 10px;
    min-height: 50px;
}

.scan-btn {
    font-size: 1.1em !important;
    padding: 12px 35px !important;
    border-radius: 8px !important;
    font-weight: 600 !important;
}

.file-clean {
    background-color: #e8f5e9 !important;
    color: #2e7d32 !important;
    border: 2px solid #a5d6a7 !important;
}

.threat-detected {
    background-color: #ffebee !important;
    color: #c62828 !important;
    border: 2px solid #ef9a9a !important;
}

.error-status {
    background-color: #fff3e0 !important;
    color: #e65100 !important;
    border: 2px solid #ffcc80 !important;
}
"""

with gr.Blocks(css=custom_css, title="Malware Detector") as demo:
    
    gr.HTML("""
        <h1 class="main-title">Malware Detector</h1>
        <p class="subtitle">Scan Windows files for malware quickly and easily</p>
    """)
    
    # Full-width two-column layout
    with gr.Row():
        # Left column: upload + scan
        with gr.Column(scale=1):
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
                elem_classes=["scan-btn"]
            )
        
        # Right column: outputs
        with gr.Column(scale=1):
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
            confidence_output = gr.Textbox(
                label="Confidence Level",
                interactive=False,
                elem_classes=["confidence-text"]
            )

    # Connect button
    scan_btn.click(
        fn=predict_pe,
        inputs=[file_input],
        outputs=[status_output, result_output, confidence_output]
    )

    # Update status display styling
    def update_status_display(status, status_style):
        return f"""<div class="status-display {status_style}">{status}</div>"""
    
    demo.load(
        fn=lambda: update_status_display("", ""),
        outputs=[status_output]
    )

if __name__ == "__main__":
    demo.launch(
        server_name="0.0.0.0",
        server_port=7860,
        show_api=False,
        share=False
    )