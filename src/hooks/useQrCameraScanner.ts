import { useCallback, useEffect, useRef, useState } from 'react';
import { decodeQrFromVideoFrame } from '../data/qrDecoder';

interface UseQrCameraScannerResult {
  cameraActive: boolean;
  cameraError: string | null;
  videoRef: React.RefObject<HTMLVideoElement | null>;
  canvasRef: React.RefObject<HTMLCanvasElement | null>;
  startScanning: () => void;
  stopScanning: () => void;
}

export function useQrCameraScanner(
  onDecoded: (rawContent: string) => void,
): UseQrCameraScannerResult {
  const [cameraActive, setCameraActive] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);

  const stopCameraStream = useCallback(() => {
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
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
          stream.getTracks().forEach((track) => track.stop());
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
            onDecoded(decoded);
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
  }, [cameraActive, onDecoded, stopCameraStream]);

  const startScanning = useCallback(() => setCameraActive(true), []);
  const stopScanning = useCallback(() => setCameraActive(false), []);

  return {
    cameraActive,
    cameraError,
    videoRef,
    canvasRef,
    startScanning,
    stopScanning,
  };
}
