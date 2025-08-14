import gradio as gr
import numpy as np
import json
import pefile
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
            "⚠️ NO FILE SELECTED",
            "Please upload a Windows executable file (.exe, .dll, .sys) to begin scanning.",
            "—",
            "Upload Required",
            ""
        )
    
    if model is None:
        return (
            "❌ SYSTEM ERROR", 
            "Malware detection engine failed to initialize. Please contact support.",
            "—",
            "Error",
            ""
        )
    
    try:
        # Get file info
        file_size = os.path.getsize(file_path)
        file_name = os.path.basename(file_path)
        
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
        
        # Generate scan details
        scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        file_info = f"File: {file_name}\nSize: {file_size:,} bytes\nScanned: {scan_time}"
        
        if malware_class:
            status = "🚨 THREAT DETECTED"
            result = f"This file has been identified as potentially malicious. We recommend quarantining or removing this file immediately."
            confidence_display = f"{confidence*100:.1f}%"
            threat_level = "HIGH RISK"
        else:
            status = "✅ FILE CLEAN"
            result = f"No threats detected in this file. The file appears to be safe for use."
            confidence_display = f"{(1-confidence)*100:.1f}%"
            threat_level = "SAFE"
        
        return status, result, confidence_display, threat_level, file_info
        
    except pefile.PEFormatError:
        return (
            "❌ INVALID FILE",
            "The uploaded file is not a valid Windows executable. Please upload a .exe, .dll, or .sys file.",
            "—",
            "Format Error",
            ""
        )
    except Exception as e:
        return (
            "❌ SCAN ERROR",
            f"An error occurred during file analysis: {str(e)}",
            "—",
            "Error",
            ""
        )

# Professional CSS styling
custom_css = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');

.gradio-container {
    max-width: 1200px !important;
    margin: 0 auto !important;
    padding: 0 !important;
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif !important;
    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%) !important;
    min-height: 100vh !important;
}

.main-container {
    background: white;
    border-radius: 16px;
    box-shadow: 0 20px 60px rgba(0,0,0,0.1);
    margin: 40px;
    overflow: hidden;
}

.header-section {
    background: linear-gradient(135deg, #2c3e50 0%, #3498db 100%);
    padding: 40px;
    text-align: center;
    color: white;
}

.app-title {
    font-size: 2.5em;
    font-weight: 700;
    margin: 0 0 8px 0;
    letter-spacing: -0.02em;
}

.app-subtitle {
    font-size: 1.2em;
    font-weight: 300;
    opacity: 0.9;
    margin: 0;
}

.content-wrapper {
    padding: 40px;
    background: #fafbfc;
}

.scan-section {
    background: white;
    border-radius: 12px;
    padding: 30px;
    box-shadow: 0 4px 20px rgba(0,0,0,0.08);
    margin-bottom: 30px;
}

.upload-area {
    border: 2px dashed #d1d9e6;
    border-radius: 12px;
    padding: 40px 30px;
    text-align: center;
    background: #f8fafc;
    transition: all 0.3s ease;
    margin-bottom: 20px;
}

.upload-area:hover {
    border-color: #3498db;
    background: #f0f8ff;
}

.results-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 20px;
    margin-top: 30px;
}

.result-card {
    background: white;
    border-radius: 12px;
    padding: 25px;
    box-shadow: 0 4px 20px rgba(0,0,0,0.08);
    border-left: 4px solid #e0e6ed;
}

.result-card.status {
    border-left-color: #3498db;
}

.result-card.threat-high {
    border-left-color: #e74c3c;
    background: linear-gradient(135deg, #fff 0%, #ffebee 100%);
}

.result-card.threat-safe {
    border-left-color: #27ae60;
    background: linear-gradient(135deg, #fff 0%, #e8f5e8 100%);
}

.card-title {
    font-size: 0.9em;
    font-weight: 600;
    color: #64748b;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    margin-bottom: 8px;
}

.card-content {
    font-size: 1.1em;
    font-weight: 600;
    color: #1e293b;
    line-height: 1.4;
}

.scan-button {
    background: linear-gradient(135deg, #3498db 0%, #2980b9 100%) !important;
    border: none !important;
    border-radius: 10px !important;
    padding: 15px 40px !important;
    font-size: 1.1em !important;
    font-weight: 600 !important;
    color: white !important;
    cursor: pointer !important;
    transition: all 0.3s ease !important;
    width: 100% !important;
    box-shadow: 0 4px 15px rgba(52, 152, 219, 0.3) !important;
}

.scan-button:hover {
    transform: translateY(-2px) !important;
    box-shadow: 0 8px 25px rgba(52, 152, 219, 0.4) !important;
}

.file-details {
    background: #f8fafc;
    border-radius: 8px;
    padding: 15px;
    font-family: 'Monaco', 'Menlo', monospace;
    font-size: 0.9em;
    color: #64748b;
    line-height: 1.6;
    white-space: pre-line;
    margin-top: 15px;
    border: 1px solid #e2e8f0;
}

.security-badge {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 8px 16px;
    background: #f1f5f9;
    border-radius: 20px;
    font-size: 0.9em;
    font-weight: 500;
    color: #475569;
    margin-top: 20px;
}

@media (max-width: 768px) {
    .main-container {
        margin: 20px;
    }
    
    .results-grid {
        grid-template-columns: 1fr;
    }
    
    .header-section {
        padding: 30px 20px;
    }
    
    .content-wrapper {
        padding: 20px;
    }
}
"""

# Create the Gradio interface
with gr.Blocks(css=custom_css, title="SecureGuard - Malware Detector", theme=gr.themes.Soft()) as demo:
    
    gr.HTML("""
    <div class="main-container">
        <div class="header-section">
            <h1 class="app-title">🛡️ SecureGuard</h1>
            <p class="app-subtitle">Advanced Malware Detection & Analysis Platform</p>
        </div>
        
        <div class="content-wrapper">
            <div class="scan-section">
                <h3 style="margin: 0 0 20px 0; color: #2c3e50; font-weight: 600;">File Analysis</h3>
    """)
    
    # Upload section
    file_input = gr.File(
        label="📁 Select Windows Executable",
        file_types=[".exe", ".dll", ".sys"],
        type="filepath",
        elem_classes=["upload-area"]
    )
    
    scan_btn = gr.Button(
        "🔍 Analyze File",
        variant="primary",
        size="lg",
        elem_classes=["scan-button"]
    )
    
    gr.HTML('</div>')  # Close scan-section
    
    # Results section
    with gr.Row():
        with gr.Column(scale=1):
            status_output = gr.Textbox(
                label="🔍 Scan Status",
                interactive=False,
                elem_classes=["result-card", "status"]
            )
            
            threat_output = gr.Textbox(
                label="⚡ Threat Level",
                interactive=False,
                elem_classes=["result-card"]
            )
        
        with gr.Column(scale=1):
            confidence_output = gr.Textbox(
                label="📊 Confidence Score",
                interactive=False,
                elem_classes=["result-card"]
            )
            
            result_output = gr.Textbox(
                label="📋 Analysis Result",
                interactive=False,
                lines=3,
                elem_classes=["result-card"]
            )
    
    # File details section
    file_info_output = gr.Textbox(
        label="📄 File Information",
        interactive=False,
        lines=3,
        elem_classes=["file-details"]
    )
    
    # Security notice
    gr.HTML("""
        <div class="security-badge">
            <span>🔒</span>
            <span>All files are analyzed locally and securely. No data is transmitted externally.</span>
        </div>
        </div> <!-- Close content-wrapper -->
    </div> <!-- Close main-container -->
    """)
    
    # Connect the scan button
    scan_btn.click(
        fn=predict_pe,
        inputs=[file_input],
        outputs=[status_output, result_output, confidence_output, threat_output, file_info_output]
    )

if __name__ == "__main__":
    demo.launch(
        server_name="0.0.0.0",
        server_port=7860,
        show_api=False,
        share=False
    )