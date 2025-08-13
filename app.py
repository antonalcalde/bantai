import gradio as gr
import numpy as np
import json
import pefile
import os
import hashlib
from keras.models import load_model
from datetime import datetime

# Load model and feature names
try:
    model = load_model("model_v2.keras")
    with open("feature_names.json", "r") as f:
        feature_names = json.load(f)
    print(f"Model loaded successfully with {len(feature_names)} features")
except Exception as e:
    print(f"Error loading model or features: {e}")
    model = None
    feature_names = []

def get_file_hash(file_bytes):
    """Calculate MD5 and SHA256 hashes of the file"""
    md5_hash = hashlib.md5(file_bytes).hexdigest()
    sha256_hash = hashlib.sha256(file_bytes).hexdigest()
    return md5_hash, sha256_hash

def analyze_pe_structure(pe):
    """Extract additional PE file information"""
    info = {}
    
    # Basic PE info
    info['Machine'] = hex(pe.FILE_HEADER.Machine)
    info['TimeDateStamp'] = datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp).strftime('%Y-%m-%d %H:%M:%S')
    info['NumberOfSections'] = pe.FILE_HEADER.NumberOfSections
    
    # Optional header info
    if hasattr(pe, 'OPTIONAL_HEADER'):
        info['Subsystem'] = pe.OPTIONAL_HEADER.Subsystem
        info['ImageBase'] = hex(pe.OPTIONAL_HEADER.ImageBase)
        info['SizeOfImage'] = pe.OPTIONAL_HEADER.SizeOfImage
    
    # Sections
    sections = []
    for section in pe.sections:
        sections.append({
            'Name': section.Name.decode().rstrip('\x00'),
            'VirtualSize': section.Misc_VirtualSize,
            'RawSize': section.SizeOfRawData,
            'Entropy': section.get_entropy()
        })
    info['Sections'] = sections
    
    return info

def predict_pe(file):
    if model is None:
        return {
            "status": "error",
            "message": "Model not loaded properly"
        }
    
    if file is None:
        return {
            "status": "error",
            "message": "No file uploaded"
        }
    
    try:
        # Read file
        with open(file.name, "rb") as f:
            file_bytes = f.read()
        
        # Basic file info
        file_size = len(file_bytes)
        md5_hash, sha256_hash = get_file_hash(file_bytes)
        
        # Parse PE file
        pe = pefile.PE(data=file_bytes)
        
        # Extract APIs
        apis = set()
        imported_dlls = []
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode().lower()
                imported_dlls.append(dll_name)
                for imp in entry.imports:
                    if imp.name:
                        apis.add(imp.name.decode().lower())
        
        # Create feature vector
        vector = [1 if api in apis else 0 for api in feature_names]
        api_count = sum(vector)
        
        # Make prediction
        input_data = np.array([vector])
        prediction = model.predict(input_data, verbose=0)
        confidence = float(prediction[0][0])
        malware_class = int((prediction > 0.5).astype(int)[0][0])
        
        # Get PE structure info
        pe_info = analyze_pe_structure(pe)
        
        # Determine risk level
        if confidence > 0.9:
            risk_level = "Very High" if malware_class else "Very Low"
        elif confidence > 0.7:
            risk_level = "High" if malware_class else "Low"
        elif confidence > 0.5:
            risk_level = "Medium" if malware_class else "Medium-Low"
        else:
            risk_level = "Low" if malware_class else "Medium"
        
        result = {
            "status": "success",
            "prediction": {
                "result": "🦠 MALWARE DETECTED" if malware_class else "✅ BENIGN",
                "confidence": f"{confidence:.2%}",
                "risk_level": risk_level,
                "raw_score": f"{confidence:.4f}"
            },
            "file_info": {
                "filename": os.path.basename(file.name),
                "size": f"{file_size:,} bytes ({file_size/1024/1024:.2f} MB)",
                "md5": md5_hash,
                "sha256": sha256_hash[:32] + "...",  # Truncate for display
                "api_count": f"{api_count} APIs detected"
            },
            "pe_analysis": pe_info,
            "imported_dlls": imported_dlls[:10],  # Show first 10 DLLs
            "suspicious_apis": [api for api in apis if api in feature_names][:15],  # Show first 15 matching APIs
            "analysis_time": datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
        
        return result
        
    except pefile.PEFormatError:
        return {
            "status": "error",
            "message": "Invalid PE file format. Please upload a valid Windows executable (.exe, .dll, .sys) file."
        }
    except Exception as e:
        return {
            "status": "error",
            "message": f"Analysis failed: {str(e)}"
        }

def format_output(result):
    """Format the analysis result for better display"""
    if isinstance(result, dict) and result.get("status") == "error":
        return f"❌ **Error:** {result.get('message', 'Unknown error')}"
    
    if isinstance(result, dict) and result.get("status") == "success":
        pred = result["prediction"]
        file_info = result["file_info"]
        
        output = f"""
## 🔍 Analysis Results

### Prediction
- **Result:** {pred['result']}
- **Confidence:** {pred['confidence']}
- **Risk Level:** {pred['risk_level']}
- **Analysis Time:** {result['analysis_time']}

### File Information
- **Filename:** {file_info['filename']}
- **Size:** {file_info['size']}
- **MD5:** `{file_info['md5']}`
- **SHA256:** `{file_info['sha256']}`
- **APIs Detected:** {file_info['api_count']}

### PE Structure
- **Machine Type:** {result['pe_analysis']['Machine']}
- **Compile Time:** {result['pe_analysis']['TimeDateStamp']}
- **Sections:** {result['pe_analysis']['NumberOfSections']}
- **Subsystem:** {result['pe_analysis']['Subsystem']}

### Imported Libraries (Top 10)
{chr(10).join([f"- {dll}" for dll in result['imported_dlls']])}

### Suspicious API Calls (Sample)
{chr(10).join([f"- {api}" for api in result['suspicious_apis'][:10]])}
        """
        return output
    
    return str(result)

# Custom CSS for better styling
custom_css = """
.gradio-container {
    max-width: 1200px !important;
}
.warning {
    background-color: #fff3cd;
    border: 1px solid #ffeaa7;
    border-radius: 5px;
    padding: 10px;
    margin: 10px 0;
}
.danger {
    background-color: #f8d7da;
    border: 1px solid #f1c2c7;
    border-radius: 5px;
    padding: 10px;
    margin: 10px 0;
}
"""

# Create enhanced interface
with gr.Blocks(css=custom_css, title="Bantai Malware Detector") as iface:
    gr.Markdown("""
    # 🛡️ Bantai Malware Detector
    
    Advanced Windows PE malware detection using machine learning. Upload a Windows executable file (.exe, .dll, .sys) 
    to analyze whether it's malicious or benign.
    
    ⚠️ **Security Notice:** Only upload files from trusted sources. This tool is for educational and research purposes.
    """)
    
    with gr.Row():
        with gr.Column(scale=1):
            gr.Markdown("### 📁 File Upload")
            file_input = gr.File(
                label="Select PE File",
                file_types=[".exe", ".dll", ".sys"],
                file_count="single"
            )
            
            with gr.Row():
                analyze_btn = gr.Button("🔍 Analyze File", variant="primary", size="lg")
                clear_btn = gr.Button("🗑️ Clear", variant="secondary")
            
            gr.Markdown("""
            ### ℹ️ Information
            - **Supported formats:** .exe, .dll, .sys
            - **Max file size:** 100MB
            - **Analysis time:** ~1-5 seconds
            - **Features analyzed:** API imports, PE structure
            """)
    
        with gr.Column(scale=2):
            gr.Markdown("### 📊 Analysis Results")
            output_display = gr.Markdown(value="Upload a file to see analysis results...")
            
            # Raw JSON output for debugging (hidden by default)
            with gr.Accordion("🔧 Raw Analysis Data", open=False):
                raw_output = gr.JSON(label="Detailed Results")
    
    # Event handlers
    def analyze_and_format(file):
        result = predict_pe(file)
        formatted = format_output(result)
        return formatted, result
    
    analyze_btn.click(
        fn=analyze_and_format,
        inputs=[file_input],
        outputs=[output_display, raw_output]
    )
    
    clear_btn.click(
        fn=lambda: (None, "Upload a file to see analysis results...", None),
        outputs=[file_input, output_display, raw_output]
    )
    
    gr.Markdown("""
    ---
    ### 🔬 How it works
    1. **PE Parsing:** Extracts structural information from Windows executables
    2. **API Analysis:** Identifies imported functions and system calls
    3. **Feature Engineering:** Creates a binary vector of API presence
    4. **ML Classification:** Uses a trained neural network for prediction
    5. **Risk Assessment:** Provides confidence scores and risk levels
    
    **Disclaimer:** This tool provides estimates and should not be the sole basis for security decisions.
    Always use multiple detection methods and trusted antivirus solutions.
    """)

# Launch with custom settings
if __name__ == "__main__":
    iface.launch(
        share=False,
        inbrowser=True,
        show_error=True,
        server_name="127.0.0.1",
        server_port=7860
    )