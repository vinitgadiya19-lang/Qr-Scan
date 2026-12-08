import React, { useEffect, useRef, useState } from 'react';
import {
  Camera,
  CameraOff,
  ImagePlus,
  QrCode,
  ShieldAlert,
  Sparkles,
  Upload,
} from 'lucide-react';
import { decodeQrFromImageFile, decodeQrFromVideoFrame, generateQrDataUrl } from '../data/qrDecoder';
import { SAMPLE_PRESETS, SampleQrPreset } from '../data/samplePresets';
import { ScanSource, WifiEnvironmentScan } from '../domain/models';

interface ScannerPanelProps {
  onQrDecoded: (
    rawContent: string,
    source: ScanSource,
    wifiEnv?: WifiEnvironmentScan,
  ) => void;
}

const TINT_CLASSES: Record<SampleQrPreset['cardTint'], string> = {
  lilac: 'bg-[#EAD9FA] dark:bg-[#2F2540]',
  yellow: 'bg-[#FDF09E] dark:bg-[#3A331C]',
  pink: 'bg-[#FCE1EE] dark:bg-[#3D2230]',
  mint: 'bg-[#D9F7E8] dark:bg-[#1D352B]',
  blue: 'bg-[#DCEBFE] dark:bg-[#1E2E42]',
};

export const ScannerPanel: React.FC<ScannerPanelProps> = ({ onQrDecoded }) => {
  const [cameraActive, setCameraActive] = useState(false);
  const [cameraRationaleOpen, setCameraRationaleOpen] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [manualInput, setManualInput] = useState('');
  const [previewQrMap, setPreviewQrMap] = useState<Record<string, string>>({});

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    let cancelled = false;
    Promise.all(
      SAMPLE_PRESETS.map(async (preset) => {
        const url = await generateQrDataUrl(preset.payload);
        return [preset.id, url] as const;
      }),
    ).then((entries) => {
      if (!cancelled) {
        setPreviewQrMap(Object.fromEntries(entries));
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!cameraActive) {
      stopCameraStream();
      return;
    }

    let rafId = 0;
    let mounted = true;

    async function startCamera() {
      setCameraError(null);
      try {
        if (!navigator.mediaDevices?.getUserMedia) {
          throw new Error('Camera access is not supported in this browser.');
        }
        const stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: 'environment' } },
          audio: false,
        });
        if (!mounted) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }
        streamRef.current = stream;
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          await videoRef.current.play();
        }

        const tick = () => {
          if (!mounted || !videoRef.current || !canvasRef.current) return;
          const decoded = decodeQrFromVideoFrame(videoRef.current, canvasRef.current);
          if (decoded) {
            setCameraActive(false);
            stopCameraStream();
            onQrDecoded(decoded, 'CAMERA');
            return;
          }
          rafId = requestAnimationFrame(tick);
        };
        rafId = requestAnimationFrame(tick);
      } catch (err) {
        const msg =
          err instanceof Error
            ? err.message
            : 'Unable to access camera. Check browser permissions or upload a QR image instead.';
        setCameraError(msg);
        setCameraActive(false);
      }
    }

    startCamera();

    return () => {
      mounted = false;
      cancelAnimationFrame(rafId);
      stopCameraStream();
    };
  }, [cameraActive, onQrDecoded]);

  function stopCameraStream() {
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
  }

  async function handleFileChange(event: React.ChangeEvent<HTMLInputElement>) {
    setUploadError(null);
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;

    try {
      const decoded = await decodeQrFromImageFile(file);
      if (!decoded) {
        setUploadError(
          'No QR code could be read from that image. Try a clearer, well-lit screenshot or photo.',
        );
        return;
      }
      onQrDecoded(decoded, 'GALLERY');
    } catch {
      setUploadError('Could not read the selected file. Please choose a PNG, JPG, or WebP image.');
    }
  }

  function handleInspectManual(e: React.FormEvent) {
    e.preventDefault();
    const cleaned = manualInput.trim();
    if (!cleaned) return;
    onQrDecoded(cleaned, 'SAMPLE');
  }

  return (
    <div className="space-y-8">
      {/* Primary Scan & Upload Split Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Left: Live Camera / Upload Card (Flow Lilac Card + Tactile Frame) */}
        <div className="lg:col-span-7 shield-card rounded-2xl bg-[#EAD9FA] dark:bg-[#272036] p-6 flex flex-col justify-between gap-5">
          <div className="flex items-start justify-between gap-4">
            <div>
              <p className="text-xs font-semibold text-[#141413]/70 dark:text-[#F4EFE6]/70">
                On-device scanner · Zero data leaves device
              </p>
              <h2 className="font-editorial text-2xl sm:text-3xl font-semibold mt-1 text-[#141413] dark:text-[#F4EFE6]">
                Scan or upload a QR code
              </h2>
            </div>
            <div className="shield-icon-tile w-12 h-12 rounded-xl flex items-center justify-center shrink-0">
              <QrCode className="w-6 h-6 text-[#141413] dark:text-[#F4EFE6]" aria-hidden="true" />
            </div>
          </div>

          {/* Camera Viewport or Rationale Empty State */}
          <div className="relative rounded-xl border-[1.5px] border-[#141413] dark:border-white/25 bg-[#141413] overflow-hidden min-h-[240px] flex flex-col items-center justify-center">
            {cameraActive ? (
              <>
                <video
                  ref={videoRef}
                  playsInline
                  muted
                  className="w-full h-[260px] object-cover"
                />
                <canvas ref={canvasRef} className="hidden" />
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-0 flex items-center justify-center"
                >
                  <div className="w-48 h-48 border-2 border-[#FF4081] rounded-2xl relative overflow-hidden">
                    <div className="animate-scan-beam h-0.5 w-full bg-[#FF4081] shadow-[0_0_8px_#FF4081]" />
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setCameraActive(false)}
                  className="absolute bottom-3 right-3 shield-pill-btn bg-white text-[#141413] px-4 py-2 rounded-full text-xs font-semibold flex items-center gap-2 min-h-[44px]"
                >
                  <CameraOff className="w-4 h-4" aria-hidden="true" />
                  <span>Stop camera</span>
                </button>
              </>
            ) : (
              <div className="p-6 text-center max-w-md space-y-3">
                <div className="w-12 h-12 rounded-xl bg-white/10 border border-white/20 mx-auto flex items-center justify-center">
                  <Camera className="w-6 h-6 text-[#FDF09E]" aria-hidden="true" />
                </div>
                <p className="text-sm font-medium text-white">
                  {cameraRationaleOpen
                    ? 'QR Shield needs camera access solely to decode barcodes locally on your device. No video is ever recorded or uploaded.'
                    : 'Point your camera at any payment, Wi-Fi, or link QR code — or upload an image from your gallery.'}
                </p>
                {cameraError && (
                  <p className="text-xs text-[#FCE1EE] bg-[#FF4081]/20 border border-[#FF4081]/40 rounded-lg px-3 py-2">
                    {cameraError}
                  </p>
                )}
              </div>
            )}
          </div>

          {/* Action Row */}
          <div className="flex flex-wrap items-center gap-3">
            {!cameraActive && (
              <button
                type="button"
                onClick={() => {
                  if (!cameraRationaleOpen) {
                    setCameraRationaleOpen(true);
                  } else {
                    setCameraActive(true);
                  }
                }}
                className="shield-pill-btn bg-[#FF4081] text-white px-5 py-2.5 rounded-full text-sm font-semibold flex items-center gap-2 min-h-[48px] whitespace-nowrap shrink-0"
              >
                <Camera className="w-4 h-4" aria-hidden="true" />
                <span>{cameraRationaleOpen ? 'Allow & start camera' : 'Scan with camera'}</span>
              </button>
            )}

            <input
              ref={fileInputRef}
              type="file"
              accept="image/*"
              onChange={handleFileChange}
              className="hidden"
              aria-label="Upload QR image from gallery"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="shield-pill-btn bg-white dark:bg-[#24212C] text-[#141413] dark:text-[#F4EFE6] px-5 py-2.5 rounded-full text-sm font-semibold flex items-center gap-2 min-h-[48px] whitespace-nowrap shrink-0"
            >
              <ImagePlus className="w-4 h-4" aria-hidden="true" />
              <span>Upload QR image</span>
            </button>
          </div>

          {uploadError && (
            <div
              role="alert"
              className="rounded-xl border-[1.5px] border-[#141413] bg-[#FCE1EE] text-[#141413] px-4 py-3 text-sm flex items-start gap-2.5"
            >
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{uploadError}</span>
            </div>
          )}
        </div>

        {/* Right: Quick Payload Inspector Card (Flow Warm Cream Card) */}
        <div className="lg:col-span-5 shield-card rounded-2xl bg-[#FFF9D6] dark:bg-[#232018] p-6 flex flex-col justify-between gap-4">
          <div>
            <p className="text-xs font-semibold text-[#141413]/70 dark:text-[#F4EFE6]/70">
              Manual payload check
            </p>
            <h3 className="font-editorial text-2xl font-semibold mt-1 text-[#141413] dark:text-[#F4EFE6]">
              Paste any QR text or URL
            </h3>
            <p className="text-sm text-[#141413]/75 dark:text-[#F4EFE6]/75 mt-2 leading-relaxed">
              Test a suspicious payment string (<span className="font-mono-code text-xs">upi://pay?...</span>),
              Wi-Fi config (<span className="font-mono-code text-xs">WIFI:T:WPA...</span>), or link
              before opening it.
            </p>
          </div>

          <form onSubmit={handleInspectManual} className="space-y-3 flex-1 flex flex-col justify-end">
            <label htmlFor="manual-qr-input" className="sr-only">
              QR payload text
            </label>
            <textarea
              id="manual-qr-input"
              rows={4}
              value={manualInput}
              onChange={(e) => setManualInput(e.target.value)}
              placeholder="upi://pay?pa=shop@okicici&pn=Tea%20Stall&am=40&#10;or WIFI:T:nopass;S:Free_Airport_WiFi;;&#10;or https://example.com"
              className="w-full rounded-xl border-[1.5px] border-[#141413] dark:border-white/25 bg-white dark:bg-[#18161D] p-3.5 text-sm font-mono-code text-[#141413] dark:text-[#F4EFE6] placeholder:text-[#141413]/40 dark:placeholder:text-white/35 focus:outline-none focus:ring-2 focus:ring-[#FF4081]"
            />
            <button
              type="submit"
              disabled={!manualInput.trim()}
              className="shield-pill-btn w-full bg-[#141413] dark:bg-[#F4EFE6] text-white dark:text-[#141413] px-5 py-3 rounded-full text-sm font-semibold flex items-center justify-center gap-2 min-h-[48px]"
            >
              <Upload className="w-4 h-4" aria-hidden="true" />
              <span>Analyze payload</span>
            </button>
          </form>
        </div>
      </div>

      {/* Interactive Sample Cards (Hawa Saathi Pastel Bento Grid) */}
      <section aria-labelledby="sample-qr-heading" className="space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <h2
              id="sample-qr-heading"
              className="font-editorial text-2xl sm:text-3xl font-semibold text-[#141413] dark:text-[#F4EFE6]"
            >
              Try realistic QR scenarios
            </h2>
            <p className="text-sm text-[#141413]/75 dark:text-[#F4EFE6]/75 mt-1">
              Tap any card to run the full on-device detector and inspect its Safety Scorecard.
            </p>
          </div>
          <span className="text-xs text-[#141413]/65 dark:text-[#F4EFE6]/65">
            Payment · Wi-Fi · Link
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {SAMPLE_PRESETS.map((preset) => {
            const qrImg = previewQrMap[preset.id];
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => onQrDecoded(preset.payload, 'SAMPLE', preset.wifiEnvironment)}
                className={`shield-card shield-card-interactive ${TINT_CLASSES[preset.cardTint]} rounded-2xl p-5 text-left flex items-center gap-4 min-h-[104px]`}
              >
                <div className="shield-icon-tile w-16 h-16 rounded-xl p-1.5 flex items-center justify-center shrink-0">
                  {qrImg ? (
                    <img
                      src={qrImg}
                      alt={`Sample QR code for ${preset.title}`}
                      className="w-full h-full object-contain rounded"
                    />
                  ) : (
                    <Sparkles className="w-6 h-6 text-[#141413] dark:text-[#F4EFE6]" aria-hidden="true" />
                  )}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-medium text-[#141413]/70 dark:text-[#F4EFE6]/70">
                    {preset.categoryLabel} · {preset.verdictHint}
                  </div>
                  <div className="font-semibold text-base text-[#141413] dark:text-[#F4EFE6] truncate mt-0.5">
                    {preset.title}
                  </div>
                  <p className="text-xs text-[#141413]/75 dark:text-[#F4EFE6]/75 mt-1 line-clamp-2">
                    {preset.subtitle}
                  </p>
                </div>
              </button>
            );
          })}
        </div>
      </section>
    </div>
  );
};
