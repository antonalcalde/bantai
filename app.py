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
        return "No file uploaded", "Please select a file to scan", ""
    if model is None:
        return "Error", "Model not loaded properly", ""
    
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
            status = "THREAT DETECTED"
            result = "This file appears to be malicious"
            status_color = "#ff4444"
            result_color = "#ffcccc"
        else:
            status = "FILE IS CLEAN"
            result = "This file appears to be safe"
            status_color = "#44cc44"
            result_color = "#ccffcc"
        
        confidence_text = f"Confidence: {confidence*100:.1f}%" if malware_class else f"Confidence: {(1-confidence)*100:.1f}%"
        return status, result, confidence_text, status_color, result_color
    except Exception as e:
        return "Error", "Could not analyze file. Make sure it's a valid Windows executable (.exe, .dll, .sys).", "", "#ffbb33", "#ffeecc"

# Modern CSS with improved styling
custom_css = """
:root {
    --primary: #4361ee;
    --danger: #ff4444;
    --success: #44cc44;
    --warning: #ffbb33;
    --dark: #2b2d42;
    --light: #f8f9fa;
    --gray: #6c757d;
    --border-radius: 12px;
    --box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
}

.gradio-container {
    max-width: 1000px !important;
    margin: 0 auto !important;
    padding: 2rem !important;
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif !important;
    background-color: #f5f7fb !important;
}

.main-title {
    text-align: center;
    color: var(--dark);
    margin-bottom: 0.5rem;
    font-size: 2.2rem;
    font-weight: 800;
    background: linear-gradient(90deg, #4361ee, #3a0ca3);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
}

.subtitle {
    text-align: center;
    color: var(--gray);
    margin-bottom: 2rem;
    font-size: 1.1rem;
    font-weight: 400;
}

.layout-container {
    background: white;
    border-radius: var(--border-radius);
    box-shadow: var(--box-shadow);
    padding: 2rem;
    margin-bottom: 2rem;
}

.layout-row {
    display: flex !important;
    flex-direction: row !important;
    width: 100% !important;
    gap: 2rem !important;
    align-items: stretch;
}

.upload-column {
    flex: 1 !important;
    min-width: 300px !important;
    display: flex !important;
    flex-direction: column !important;
}

.results-column {
    flex: 1 !important;
    min-width: 300px !important;
    display: flex !important;
    flex-direction: column !important;
    gap: 1.5rem !important;
}

.upload-section {
    background: #f8f9fa;
    border-radius: var(--border-radius);
    padding: 2rem;
    text-align: center;
    border: 2px dashed #ced4da;
    height: 100%;
    display: flex;
    flex-direction: column;
    justify-content: center;
    align-items: center;
    transition: all 0.3s ease;
    cursor: pointer;
}

.upload-section:hover {
    border-color: var(--primary);
    background: rgba(67, 97, 238, 0.05);
}

.upload-icon {
    font-size: 3rem;
    color: var(--primary);
    margin-bottom: 1rem;
}

.file-info {
    margin-top: 1rem;
    font-size: 0.9rem;
    color: var(--gray);
}

.status-card {
    border-radius: var(--border-radius);
    padding: 1.5rem;
    box-shadow: var(--box-shadow);
    background: white;
}

.status-header {
    display: flex;
    align-items: center;
    margin-bottom: 1rem;
    font-weight: 600;
    color: var(--dark);
}

.status-icon {
    margin-right: 0.75rem;
    font-size: 1.5rem;
}

.scan-btn {
    font-size: 1.1rem !important;
    padding: 1rem 2rem !important;
    border-radius: var(--border-radius) !important;
    font-weight: 600 !important;
    margin-top: 1.5rem !important;
    width: 100% !important;
    background: var(--primary) !important;
    color: white !important;
    border: none !important;
    transition: all 0.2s ease !important;
}

.scan-btn:hover {
    transform: translateY(-2px);
    box-shadow: 0 4px 12px rgba(67, 97, 238, 0.3);
}

.danger-bg {
    background-color: var(--danger) !important;
    color: white !important;
}

.success-bg {
    background-color: var(--success) !important;
    color: white !important;
}

.warning-bg {
    background-color: var(--warning) !important;
    color: white !important;
}

.progress-bar {
    height: 8px;
    background: #e9ecef;
    border-radius: 4px;
    margin-top: 0.5rem;
    overflow: hidden;
}

.progress-fill {
    height: 100%;
    background: var(--primary);
    border-radius: 4px;
    transition: width 0.4s ease;
}

.footer {
    text-align: center;
    margin-top: 2rem;
    color: var(--gray);
    font-size: 0.9rem;
}
"""

with gr.Blocks(css=custom_css, title="SecureScan Pro") as demo:
    gr.HTML("""
    <h1 class="main-title">SecureScan Pro</h1>
    <p class="subtitle">Advanced malware detection for Windows executables</p>
    """)

    with gr.Column(elem_classes=["layout-container"]):
        with gr.Row(elem_classes=["layout-row"]):
            # Left column: upload + scan
            with gr.Column(elem_classes=["upload-column"]):
                with gr.Column(elem_classes=["upload-section"]):
                    gr.HTML("""
                    <div class="upload-icon">
                        <svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" fill="currentColor" viewBox="0 0 16 16">
                            <path d="M.5 9.9a.5.5 0 0 1 .5.5v2.5a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-2.5a.5.5 0 0 1 1 0v2.5a2 2 0 0 1-2 2H2a2 2 0 0 1-2-2v-2.5a.5.5 0 0 1 .5-.5z"/>
                            <path d="M7.646 1.146a.5.5 0 0 1 .708 0l3 3a.5.5 0 0 1-.708.708L8.5 2.707V11.5a.5.5 0 0 1-1 0V2.707L5.354 4.854a.5.5 0 1 1-.708-.708l3-3z"/>
                        </svg>
                    </div>
                    <h3>Select file to scan</h3>
                    <p>Drag & drop your file here or click to browse</p>
                    <p class="file-info">Supports: .exe, .dll, .sys files</p>
                    """)
                    file_input = gr.File(
                        file_types=[".exe", ".dll", ".sys"],
                        type="filepath",
                        visible=False
                    )
                scan_btn = gr.Button(
                    "Scan File Now",
                    variant="primary",
                    elem_classes=["scan-btn"]
                )

            # Right column: outputs
            with gr.Column(elem_classes=["results-column"]):
                with gr.Column(elem_classes=["status-card"]) as status_card:
                    status_header = gr.HTML("""
                    <div class="status-header">
                        <span class="status-icon">📊</span>
                        <span>Scan Results</span>
                    </div>
                    """)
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
                        interactive=False
                    )
                    gr.HTML("""
                    <div class="progress-bar">
                        <div class="progress-fill" id="confidence-bar"></div>
                    </div>
                    """)

    gr.HTML("""
    <div class="footer">
        <p>SecureScan Pro v2.0 | Advanced Malware Detection</p>
    </div>
    """)

    def update_ui(status, result, confidence, status_color, result_color):
        return (
            gr.update(value=status, style={"background-color": status_color, "color": "white"}),
            gr.update(value=result, style={"background-color": result_color}),
            gr.update(value=confidence),
            f"<script>document.getElementById('confidence-bar').style.width = '{confidence.split(': ')[1].replace('%','')}%';</script>"
        )

    scan_btn.click(
        fn=predict_pe,
        inputs=[file_input],
        outputs=[status_output, result_output, confidence_output, status_card, status_card]
    ).then(
        fn=update_ui,
        inputs=[status_output, result_output, confidence_output, status_output, result_output],
        outputs=[status_output, result_output, confidence_output, gr.HTML()]
    )

if __name__ == "__main__":
    demo.launch(
        server_name="0.0.0.0",
        server_port=7860,
        show_api=False,
        share=False
    )