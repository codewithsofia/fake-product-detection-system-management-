// Browser QR camera & file scanner helper built on html5-qrcode
class ProductSureScanner {
  constructor(regionId, targetInputId, statusElId, onDetectedCallback) {
    this.regionId = regionId;
    this.targetInput = document.getElementById(targetInputId);
    this.statusEl = document.getElementById(statusElId);
    this.onDetected = onDetectedCallback || null;
    this.html5QrCode = null;
    this.isRunning = false;
  }

  _setStatus(message, isError = false) {
    if (!this.statusEl) return;
    this.statusEl.textContent = message;
    this.statusEl.className = isError ? "small text-danger mt-2" : "small text-success mt-2";
  }

  async startCamera() {
    if (typeof Html5Qrcode === "undefined") {
      this._setStatus("QR scanner library failed to load. Please enter the code manually or upload an image.", true);
      return;
    }
    if (this.isRunning) {
      await this.stopCamera();
      return;
    }
    try {
      this.html5QrCode = new Html5Qrcode(this.regionId);
      const cameras = await Html5Qrcode.getCameras();
      if (!cameras || cameras.length === 0) {
        this._setStatus("No camera detected on this device. You can upload a QR image or paste the code.", true);
        return;
      }
      const preferred = cameras.find((c) => /back|rear|environment/i.test(c.label)) || cameras[0];
      await this.html5QrCode.start(
        preferred.id,
        { fps: 10, qrbox: { width: 220, height: 220 } },
        (decodedText) => {
          if (this.targetInput) {
            this.targetInput.value = decodedText.trim();
          }
          this._setStatus("QR code captured successfully.");
          this.stopCamera();
          if (this.onDetected) {
            this.onDetected(decodedText.trim());
          }
        },
        () => {}
      );
      this.isRunning = true;
      this._setStatus("Camera active. Point your device camera at the QR code.");
    } catch (err) {
      this._setStatus("Camera access unavailable or denied. Use QR image upload or manual input.", true);
    }
  }

  async stopCamera() {
    if (this.html5QrCode && this.isRunning) {
      try {
        await this.html5QrCode.stop();
        await this.html5QrCode.clear();
      } catch (e) {}
      this.isRunning = false;
    }
  }

  async scanImageFile(file) {
    if (!file) return;
    if (typeof Html5Qrcode === "undefined") {
      this._setStatus("QR scanner library unavailable.", true);
      return;
    }
    try {
      if (this.isRunning) {
        await this.stopCamera();
      }
      const scanner = new Html5Qrcode(this.regionId);
      const decodedText = await scanner.scanFile(file, true);
      if (this.targetInput) {
        this.targetInput.value = decodedText.trim();
      }
      this._setStatus("QR code decoded from uploaded image.");
      if (this.onDetected) {
        this.onDetected(decodedText.trim());
      }
    } catch (err) {
      this._setStatus("Could not detect a valid QR code in the selected image.", true);
    }
  }
}
