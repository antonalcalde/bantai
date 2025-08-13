import gradio as gr
import numpy as np
import json
import pefile
from keras.models import load_model

# Load model and feature names
model = load_model("models/model_v2.keras")
with open("models/feature_names.json", "r") as f:
    feature_names = json.load(f)

def predict_pe(file_path):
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
        malware_class = int((prediction > 0.5).astype(int)[0][0])
        return {
            "Result": "Malware" if malware_class else "Benign",
            "Confidence": float(prediction[0][0])
        }
    except Exception as e:
        return {"Error": str(e)}


# Create Gradio interface
iface = gr.Interface(
    fn=predict_pe,
    inputs=gr.File(label="Upload PE File"),
    outputs=gr.JSON(label="Prediction"),
    title="PE Malware Detector",
    description="Upload a Windows PE file (.exe, .dll) to predict whether it is malware or benign."
)

iface.launch()
