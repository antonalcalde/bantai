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
        status_html = "<div style='padding:15px; border-radius:8px; min-height:60px;'>Awaiting file upload...</div>"
        return status_html, "Please select a file to scan", ""

    if model is None:
        status_html = "<div style='padding:15px; border-radius:8px; min-height:60px; background-color:#ffcccc; font-weight:bold; font-size:1.5em;'>Error</div>"
        return status_html, "", ""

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
            status_html = "<div style='padding:15px; border-radius:8px; min-height:60px; background-color:#ffcccc; font-weight:bold; font-size:1.5em;'>Malware</div>"
            result = "This file appears to be malicious"
            confidence_text = f"Confidence: {confidence*100:.1f}%"
        else:
            status_html = "<div style='padding:15px; border-radius:8px; min-height:60px; background-color:#ccffcc; font-weight:bold; font-size:1.5em;'>Clean</div>"
            result = "This file appears to be safe"
            confidence_text = f"Confidence: {(1-confidence)*100:.1f}%"

        return status_html, result, confidence_text

    except Exception as e:
        status_html = "<div style='padding:15px; border-radius:8px; min-height:60px; background-color:#ffcccc; font-weight:bold; font-size:1.5em;'>Error</div>"
        return status_html, "Could not analyze file. Make sure it's a valid Windows executable (.exe, .dll, .sys).", ""


# CSS including fixed layout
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
.layout-row {
    display: flex !important;
    flex-direction: row !important;
    width: 100% !important;
    gap: 30px !important;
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
    gap: 15px !important;
}
.upload-section {
    background: #f0f0f0;
    border-radius: 12px;
    padding: 25px;
    text-align: center;
    border: 2px dashed #ccc;
    height: 100%;
    display: flex;
    flex-direction: column;
}
.upload-section:hover {
    border-color: #007bff;
    background: #e6f0ff;
}
.result-text, .confidence-text {
    font-size: 1.1em;
    padding: 15px;
    min-height: 50px;
}
.scan-btn {
    font-size: 1.1em !important;
    padding: 12px 35px !important;
    border-radius: 8px !important;
    font-weight: 600 !important;
    margin-top: 20px !important;
    width: 100%;
}
"""

with gr.Blocks(css=custom_css, title="Bantai") as demo:
    gr.HTML("""
    <h1 class="main-title">Bantai</h1>
    <p class="subtitle">Scan Windows files for malware quickly and easily</p>
    """)

    with gr.Row(elem_classes=["layout-row"]):
        # Left column: upload + scan
        with gr.Column(elem_classes=["upload-column"]):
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
        with gr.Column(elem_classes=["results-column"]):
            status_output = gr.HTML(
                "<div style='padding:15px; border-radius:8px; min-height:60px;'>Awaiting file upload...</div>"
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

    # Scan button click
    scan_btn.click(
        fn=predict_pe,
        inputs=[file_input],
        outputs=[status_output, result_output, confidence_output]
    )

if __name__ == "__main__":
    demo.launch(
        server_name="0.0.0.0",
        server_port=7860,
        show_api=False,
        share=False
    )
