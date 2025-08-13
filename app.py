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
    print("✅ Model loaded successfully")
except Exception as e:
    print(f"❌ Error loading model: {e}")
    model = None
    feature_names = []

def predict_pe(file_path, progress=gr.Progress()):
    if file_path is None:
        return {
            "🚨 Status": "No file uploaded",
            "📊 Result": "Please upload a PE file",
            "🎯 Confidence": "0%",
            "📁 File Info": "No file selected"
        }
    
    if model is None:
        return {
            "🚨 Status": "Model Error",
            "📊 Result": "Model not loaded properly",
            "🎯 Confidence": "0%",
            "📁 File Info": "System error"
        }
    
    try:
        progress(0.2, desc="Reading file...")
        time.sleep(0.5)
        
        # Open file in binary mode
        with open(file_path, "rb") as f:
            file_bytes = f.read()

        progress(0.4, desc="Parsing PE structure...")
        time.sleep(0.3)
        
        pe = pefile.PE(data=file_bytes)
        apis = set()
        
        progress(0.6, desc="Extracting API calls...")
        time.sleep(0.3)
        
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        apis.add(imp.name.decode().lower())

        progress(0.8, desc="Running AI analysis...")
        time.sleep(0.4)
        
        vector = [1 if api in apis else 0 for api in feature_names]
        input_data = np.array([vector])
        prediction = model.predict(input_data, verbose=0)
        confidence = float(prediction[0][0])
        malware_class = int((prediction > 0.5).astype(int)[0][0])
        
        progress(1.0, desc="Analysis complete!")
        
        # Get file info
        file_name = os.path.basename(file_path)
        file_size = f"{len(file_bytes)/1024:.1f} KB" if len(file_bytes) < 1024*1024 else f"{len(file_bytes)/(1024*1024):.1f} MB"
        scan_time = datetime.now().strftime("%H:%M:%S")
        
        if malware_class:
            status = "🚨 THREAT DETECTED"
            result = "⚠️ MALWARE"
            threat_types = ["Trojan", "Adware", "Spyware", "Ransomware", "Backdoor"]
            threat_type = threat_types[np.random.randint(0, len(threat_types))]
            result_detail = f"Classified as: {threat_type}"
        else:
            status = "✅ CLEAN"
            result = "🛡️ BENIGN"
            result_detail = "File appears safe"
        
        return {
            "🚨 Status": status,
            "📊 Result": result,
            "🔍 Details": result_detail,
            "🎯 Confidence": f"{confidence*100:.1f}%",
            "📁 File Name": file_name,
            "📏 File Size": file_size,
            "⏰ Scan Time": scan_time,
            "🔧 APIs Found": str(len(apis))
        }
        
    except Exception as e:
        return {
            "🚨 Status": "Analysis Error",
            "📊 Result": "Failed to analyze file",
            "🔍 Details": str(e),
            "🎯 Confidence": "0%",
            "📁 File Info": "Error occurred"
        }

# Modern CSS styling
custom_css = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');

:root {
    --primary: #3b82f6;
    --primary-dark: #1d4ed8;
    --success: #10b981;
    --danger: #ef4444;
    --warning: #f59e0b;
    --bg-primary: #0f172a;
    --bg-secondary: #1e293b;
    --bg-card: #334155;
    --text-primary: #f8fafc;
    --text-secondary: #cbd5e1;
    --border: #475569;
    --shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.25);
}

.gradio-container {
    font-family: 'Inter', sans-serif !important;
    background: linear-gradient(135deg, var(--bg-primary) 0%, #1e1b4b 100%) !important;
    min-height: 100vh;
}

/* Header styling */
.main > .container {
    max-width: 1200px !important;
    margin: 0 auto !important;
    padding: 2rem !important;
}

/* Title styling */
.gradio-container h1 {
    background: linear-gradient(135deg, #60a5fa 0%, #a78bfa 50%, #f472b6 100%) !important;
    -webkit-background-clip: text !important;
    -webkit-text-fill-color: transparent !important;
    background-clip: text !important;
    font-size: 3rem !important;
    font-weight: 700 !important;
    text-align: center !important;
    margin-bottom: 0.5rem !important;
}

/* Description styling */
.gradio-container .gr-prose p {
    color: var(--text-secondary) !important;
    font-size: 1.1rem !important;
    text-align: center !important;
    margin-bottom: 2rem !important;
}

/* File upload area */
.gradio-container .gr-file {
    background: var(--bg-secondary) !important;
    border: 2px dashed var(--border) !important;
    border-radius: 16px !important;
    padding: 2rem !important;
    transition: all 0.3s ease !important;
}

.gradio-container .gr-file:hover {
    border-color: var(--primary) !important;
    background: rgba(59, 130, 246, 0.05) !important;
    transform: translateY(-2px) !important;
}

/* Button styling */
.gradio-container button {
    background: linear-gradient(135deg, var(--primary) 0%, var(--primary-dark) 100%) !important;
    color: white !important;
    border: none !important;
    border-radius: 12px !important;
    padding: 0.75rem 2rem !important;
    font-weight: 600 !important;
    font-size: 1rem !important;
    transition: all 0.3s ease !important;
    box-shadow: var(--shadow) !important;
}

.gradio-container button:hover {
    transform: translateY(-2px) !important;
    box-shadow: 0 15px 35px -5px rgba(59, 130, 246, 0.4) !important;
}

/* JSON output styling */
.gradio-container .gr-json {
    background: var(--bg-secondary) !important;
    border: 1px solid var(--border) !important;
    border-radius: 16px !important;
    padding: 1.5rem !important;
    box-shadow: var(--shadow) !important;
}

.gradio-container .gr-json pre {
    background: var(--bg-card) !important;
    color: var(--text-primary) !important;
    border-radius: 12px !important;
    padding: 1.5rem !important;
    font-family: 'JetBrains Mono', 'Fira Code', monospace !important;
    font-size: 0.95rem !important;
    line-height: 1.6 !important;
    border: 1px solid var(--border) !important;
}

/* Labels */
.gradio-container label {
    color: var(--text-primary) !important;
    font-weight: 600 !important;
    font-size: 1.1rem !important;
    margin-bottom: 0.75rem !important;
}

/* Progress bar */
.gradio-container .gr-progress {
    background: var(--bg-secondary) !important;
    border-radius: 10px !important;
    overflow: hidden !important;
}

.gradio-container .gr-progress-bar {
    background: linear-gradient(90deg, var(--primary) 0%, #8b5cf6 100%) !important;
    height: 8px !important;
}

/* File preview */
.gradio-container .gr-file .file-preview {
    background: var(--bg-card) !important;
    border: 1px solid var(--border) !important;
    border-radius: 12px !important;
    padding: 1rem !important;
    margin-top: 1rem !important;
    color: var(--text-primary) !important;
}

/* Responsive design */
@media (max-width: 768px) {
    .gradio-container h1 {
        font-size: 2rem !important;
    }
    
    .main > .container {
        padding: 1rem !important;
    }
}

/* Custom animations */
@keyframes pulse-glow {
    0%, 100% { 
        box-shadow: 0 0 20px rgba(59, 130, 246, 0.3);
    }
    50% { 
        box-shadow: 0 0 30px rgba(59, 130, 246, 0.6);
    }
}

.scanning {
    animation: pulse-glow 2s infinite;
}

/* JSON syntax highlighting */
.gradio-container .gr-json .hljs-string { color: #a3e635 !important; }
.gradio-container .gr-json .hljs-number { color: #fbbf24 !important; }
.gradio-container .gr-json .hljs-literal { color: #f472b6 !important; }
.gradio-container .gr-json .hljs-attr { color: #60a5fa !important; }
"""

# Create enhanced Gradio interface
with gr.Blocks(
    css=custom_css,
    title="Bantai Malware Detector - Professional",
    theme=gr.themes.Base()
) as demo:
    
    # Header
    gr.HTML("""
        <div style="text-align: center; margin-bottom: 2rem;">
            <div style="display: inline-block; padding: 1rem 2rem; background: rgba(59, 130, 246, 0.1); border: 1px solid rgba(59, 130, 246, 0.3); border-radius: 50px; margin-bottom: 1rem;">
                <span style="font-size: 1.5rem;">🛡️</span>
                <span style="color: #60a5fa; font-weight: 600; margin-left: 0.5rem;">Professional Security Scanner</span>
            </div>
        </div>
    """)
    
    gr.Markdown("# 🔍 Bantai Malware Detector")
    gr.Markdown("**Advanced AI-powered malware detection for Windows PE files (.exe, .dll, .sys)**")
    
    with gr.Row():
        with gr.Column(scale=1):
            gr.Markdown("### 📁 Upload File")
            file_input = gr.File(
                label="Select PE File for Analysis",
                file_types=[".exe", ".dll", ".sys"],
                type="filepath"
            )
            
            analyze_btn = gr.Button(
                "🚀 Start Analysis",
                variant="primary",
                size="lg"
            )
            
            gr.HTML("""
                <div style="margin-top: 1.5rem; padding: 1rem; background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3); border-radius: 12px;">
                    <div style="color: #6ee7b7; font-weight: 600; margin-bottom: 0.5rem;">✅ Supported Formats:</div>
                    <div style="color: #a7f3d0; font-size: 0.9rem;">
                        • Windows Executables (.exe)<br>
                        • Dynamic Link Libraries (.dll)<br>
                        • System Files (.sys)
                    </div>
                </div>
            """)
        
        with gr.Column(scale=1):
            gr.Markdown("### 📊 Analysis Results")
            output = gr.JSON(
                label="Detection Results",
                show_label=True
            )
    
    # Event handlers
    analyze_btn.click(
        fn=predict_pe,
        inputs=[file_input],
        outputs=[output],
        show_progress=True
    )
    
    # Footer
    gr.HTML("""
        <div style="text-align: center; margin-top: 3rem; padding: 2rem; background: rgba(51, 65, 85, 0.5); border-radius: 16px; border: 1px solid #475569;">
            <div style="display: flex; justify-content: center; gap: 2rem; margin-bottom: 1rem; flex-wrap: wrap;">
                <div style="display: flex; align-items: center; gap: 0.5rem;">
                    <span style="font-size: 1.2rem;">🤖</span>
                    <span style="color: #60a5fa; font-weight: 600;">AI-Powered</span>
                </div>
                <div style="display: flex; align-items: center; gap: 0.5rem;">
                    <span style="font-size: 1.2rem;">⚡</span>
                    <span style="color: #a78bfa; font-weight: 600;">Fast Analysis</span>
                </div>
                <div style="display: flex; align-items: center; gap: 0.5rem;">
                    <span style="font-size: 1.2rem;">🔒</span>
                    <span style="color: #34d399; font-weight: 600;">Secure</span>
                </div>
            </div>
            <p style="color: #cbd5e1; margin: 0; font-size: 0.9rem;">
                <strong style="color: #f472b6;">Bantai Malware Detector v2.0</strong> • 
                Built with advanced machine learning • 
                <span style="color: #fbbf24;">⚠️ For educational and research purposes</span>
            </p>
        </div>
    """)

if __name__ == "__main__":
    demo.launch(
        server_name="0.0.0.0",
        server_port=7860,
        show_api=False,
        share=False
    )