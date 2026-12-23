import React, { useEffect, useRef, useState } from 'react';
import {
  CheckCircle2,
  Cpu,
  Eraser,
  FileSearch,
  Play,
  Server,
  Sparkles,
  Upload,
  WifiOff,
} from 'lucide-react';
import { AlertBanner } from '../components/common/AlertBanner';
import { CheckStatusBadge, PillBadge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { Card, CardHeader } from '../components/common/Card';
import { EmptyState } from '../components/common/EmptyState';
import { PageHeader } from '../components/common/PageHeader';
import { RiskGauge } from '../components/common/RiskGauge';
import { useAppContext } from '../hooks/useAppContext';
import { useToast } from '../hooks/useToast';
import {
  analyzeDeepfakeViaApi,
  ApiValidationError,
  BackendDeepfakeResponse,
} from '../services/api';
import {
  analyzeImageForensics,
  DEEPFAKE_DISCLAIMER,
  ForensicFinding,
  generateSampleForensicImage,
  ImageForensicsResult,
  validateForensicImageFile,
} from '../services/imageForensics';
import { formatBytes, riskToStatus } from '../utils/formatters';

const PROGRESS_STAGES = [
  'Uploading & validating image container...',
  'Scanning EXIF & AI software metadata signatures...',
  'Running Pillow Error Level Analysis (ELA) recompression...',
  'Computing NumPy Laplacian noise variance & spatial CV...',
  'Compiling forensic report...',
];

function computeAspectRatio(w: number, h: number): string {
  if (!w || !h) return 'N/A';
  const gcd = (a: number, b: number): number => (b === 0 ? a : gcd(b, a % b));
  const d = gcd(w, h);
  return `${Math.round(w / d)}:${Math.round(h / d)}`;
}

function mapBackendDeepfakeToResult(
  res: BackendDeepfakeResponse,
  file: File
): ImageForensicsResult {
  const findings: ForensicFinding[] = res.indicators.map((ind) => {
    const category: ForensicFinding['category'] = ind.id.includes('ELA')
      ? 'Compression & Artifacts'
      : ind.id.includes('NOISE')
        ? 'Pixel Statistics'
        : ind.id.includes('DIM')
          ? 'Geometry & Format'
          : 'Metadata';
    return {
      id: ind.id,
      category,
      title: ind.name,
      status: ind.status,
      detail: ind.detail,
      metric: ind.weight > 0 ? `+${ind.weight} risk` : '0 risk',
    };
  });

  const metadataFound = [
    ...res.metrics.camera_exif_fields.map((f) => `EXIF:${f}`),
    ...(res.metrics.exif_tags_count > 0 ? [`${res.metrics.exif_tags_count} EXIF tag(s)`] : []),
  ];
  const softwareSignatures = [
    ...res.metrics.ai_metadata_matches,
    ...res.metrics.editor_metadata_matches,
  ];

  return {
    fileName: res.filename,
    mimeType: file.type || `image/${res.format.toLowerCase()}`,
    detectedFormat: res.format,
    fileSize: res.file_size_bytes,
    width: res.dimensions.width,
    height: res.dimensions.height,
    aspectRatio: computeAspectRatio(res.dimensions.width, res.dimensions.height),
    metadataFound,
    softwareSignatures,
    heuristicAnomalyScore: res.risk_score,
    classification: res.verdict,
    metrics: {
      noiseVariance: res.metrics.noise_variance,
      edgeSharpnessIndex: res.metrics.ela_p95,
      blockBoundaryRatio: res.metrics.ela_block_cv,
      colorEntropy: res.metrics.ela_mean,
      clippedPixelPercent: res.metrics.noise_block_cv,
    },
    findings,
    modelSlotStatus: 'FastAPI Pillow + NumPy Forensic Engine Active',
    disclaimer: res.disclaimer,
    analyzedAt: res.created_at,
  };
}

export function DeepfakeDetector() {
  const {
    addScanRecord,
    addNotification,
    refreshBackendHistory,
    refreshBackendHealth,
  } = useAppContext();
  const { notify } = useToast();

  const [file, setFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [progress, setProgress] = useState(0);
  const [stageText, setStageText] = useState('');
  const [result, setResult] = useState<ImageForensicsResult | null>(null);
  const [backendMetrics, setBackendMetrics] = useState<BackendDeepfakeResponse['metrics'] | null>(
    null
  );
  const [recommendations, setRecommendations] = useState<string[]>([]);
  const [engineSource, setEngineSource] = useState<'backend' | 'local' | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    return () => {
      if (previewUrl) URL.revokeObjectURL(previewUrl);
    };
  }, [previewUrl]);

  const handleSelectFile = (selected: File | undefined) => {
    if (!selected) return;
    setError(null);
    setResult(null);
    setBackendMetrics(null);
    setRecommendations([]);
    setEngineSource(null);
    try {
      validateForensicImageFile(selected);
      if (previewUrl) URL.revokeObjectURL(previewUrl);
      setFile(selected);
      setPreviewUrl(URL.createObjectURL(selected));
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unsupported image file.';
      setError(msg);
      notify('error', 'Invalid image', msg);
    }
  };

  const handleLoadSample = async () => {
    try {
      const sample = await generateSampleForensicImage();
      handleSelectFile(sample);
      notify('info', 'Synthetic test image loaded', 'Ready for forensic inspection.');
    } catch (err) {
      notify('error', 'Could not create sample image', err instanceof Error ? err.message : undefined);
    }
  };

  const handleAnalyze = async () => {
    if (!file) {
      setError('Upload a JPG, JPEG, PNG, or WEBP image first.');
      return;
    }

    setError(null);
    setAnalyzing(true);
    setProgress(15);
    setStageText(PROGRESS_STAGES[0]);

    try {
      setStageText(PROGRESS_STAGES[1]);
      setProgress(40);

      try {
        const apiRes = await analyzeDeepfakeViaApi(file);
        setStageText(PROGRESS_STAGES[4]);
        setProgress(100);

        const mapped = mapBackendDeepfakeToResult(apiRes, file);
        setResult(mapped);
        setBackendMetrics(apiRes.metrics);
        setRecommendations(apiRes.recommendations ?? []);
        setEngineSource('backend');

        void refreshBackendHistory();
        void refreshBackendHealth();

        if (mapped.classification === 'High' || mapped.classification === 'Critical') {
          addNotification({
            title: `${mapped.classification} Anomaly in Deepfake Detector`,
            message: `${mapped.fileName} scored ${mapped.heuristicAnomalyScore}/100.`,
            severity: mapped.classification === 'Critical' ? 'critical' : 'warning',
            route: '/history',
          });
        }

        notify(
          mapped.heuristicAnomalyScore >= 60 ? 'warning' : 'success',
          'Forensic scan complete (FastAPI Backend)',
          `ELA & Noise score: ${mapped.heuristicAnomalyScore}/100 — ${mapped.classification} · Saved to SQLite`
        );
      } catch (err) {
        if (err instanceof ApiValidationError) {
          throw err;
        }
        // Backend offline -> seamless local Canvas fallback
        setStageText('Backend offline — running local Canvas forensics fallback...');
        setProgress(70);

        const forensicResult = await analyzeImageForensics(file);
        setProgress(100);
        setResult(forensicResult);
        setBackendMetrics(null);
        setRecommendations([]);
        setEngineSource('local');

        addScanRecord({
          moduleId: 'deepfake',
          moduleName: 'Deepfake Image Detector',
          target: `${forensicResult.fileName} (${forensicResult.width}×${forensicResult.height})`,
          riskScore: forensicResult.heuristicAnomalyScore,
          classification: forensicResult.classification,
          status: riskToStatus(forensicResult.classification),
          summary: `Local heuristic anomaly index ${forensicResult.heuristicAnomalyScore}/100. Not proof of authenticity or manipulation.`,
          findings: forensicResult.findings.map((f) => `${f.status}: ${f.title}`),
          modeTag: 'Experimental Forensics',
        });

        notify(
          'info',
          'Forensic scan complete (Local Fallback)',
          `Backend offline · Local index: ${forensicResult.heuristicAnomalyScore}/100`
        );
        void refreshBackendHealth();
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Forensic analysis failed.';
      setError(msg);
      notify('error', 'Analysis failed', msg);
    } finally {
      setAnalyzing(false);
    }
  };

  const handleClear = () => {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setFile(null);
    setPreviewUrl(null);
    setResult(null);
    setBackendMetrics(null);
    setRecommendations([]);
    setEngineSource(null);
    setError(null);
    setProgress(0);
    setStageText('');
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Deepfake Image Detector"
        description="Inspect image EXIF/AI metadata, Error Level Analysis (ELA) compression residuals, and Laplacian noise variance via Pillow & NumPy on FastAPI (with local Canvas fallback)."
        modeTag={engineSource === 'backend' ? 'FastAPI Backend' : 'Experimental Forensics'}
        honestScope="Runs Pillow + NumPy ELA & noise forensics on FastAPI (/api/analyze/deepfake) when online, or falls back to local Canvas heuristics if offline."
      />

      {/* Mandatory Prominent Disclaimer */}
      <AlertBanner variant="warning" title="Forensic Heuristics — Mandatory Disclaimer">
        <strong className="text-[#FDE68A]">{result?.disclaimer ?? DEEPFAKE_DISCLAIMER}</strong>{' '}
        Metadata tags, Error Level Analysis, and noise variance are triage indicators and do not
        replace a forensic examiner or prove authenticity.
      </AlertBanner>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Upload & Preview */}
        <Card className="lg:col-span-5 space-y-4">
          <CardHeader
            title="Image Input"
            description="Supports JPG, JPEG, PNG, and WEBP (FastAPI Pillow/NumPy with local fallback)"
            action={
              <Button
                variant="secondary"
                size="sm"
                onClick={handleLoadSample}
                icon={<Sparkles className="h-3.5 w-3.5" />}
              >
                Sample Image
              </Button>
            }
          />

          <input
            ref={fileInputRef}
            type="file"
            accept=".jpg,.jpeg,.png,.webp,image/jpeg,image/png,image/webp"
            className="hidden"
            onChange={(e) => handleSelectFile(e.target.files?.[0])}
          />

          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="w-full rounded-xl border-2 border-dashed border-vyra-border hover:border-[#14b8a6]/50 bg-vyra-bg/60 p-6 text-center transition-colors"
          >
            <Upload className="h-6 w-6 text-[#2dd4bf] mx-auto mb-2" />
            <p className="text-xs font-semibold text-vyra-text">
              {file ? file.name : 'Click to upload image for forensic inspection'}
            </p>
            <p className="text-[11px] text-vyra-muted mt-1">
              {file ? `${formatBytes(file.size)} · ${file.type || 'image'}` : 'JPG, JPEG, PNG, WEBP · Max 25 MB'}
            </p>
          </button>

          {previewUrl && (
            <div className="rounded-xl bg-vyra-bg border border-vyra-border p-3 space-y-2">
              <img
                src={previewUrl}
                alt="Uploaded forensic target"
                className="w-full h-52 object-contain rounded-lg bg-[#06090e]"
              />
              {result && (
                <div className="flex flex-wrap items-center justify-between text-[11px] font-mono text-vyra-muted pt-1">
                  <span>
                    {result.width} × {result.height} ({result.aspectRatio})
                  </span>
                  <span>{result.detectedFormat}</span>
                </div>
              )}
            </div>
          )}

          {analyzing && (
            <div className="rounded-xl bg-vyra-bg border border-[#14b8a6]/30 p-3.5 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="text-vyra-text font-medium">{stageText}</span>
                <span className="font-mono text-[#2dd4bf]">{progress}%</span>
              </div>
              <div className="h-2 w-full rounded-full bg-[#0d141c] overflow-hidden">
                <div
                  className="h-full bg-[#14b8a6] transition-all duration-200"
                  style={{ width: `${progress}%` }}
                />
              </div>
            </div>
          )}

          {error && <AlertBanner variant="critical">{error}</AlertBanner>}

          <div className="flex flex-wrap gap-2.5">
            <Button
              variant="primary"
              loading={analyzing}
              onClick={handleAnalyze}
              icon={<Play className="h-4 w-4" />}
            >
              Run Forensic Analysis
            </Button>
            <Button
              variant="secondary"
              onClick={handleClear}
              disabled={!file && !result}
              icon={<Eraser className="h-4 w-4" />}
            >
              Clear
            </Button>
          </div>
        </Card>

        {/* Results Dashboard */}
        <Card className="lg:col-span-7 space-y-5">
          <CardHeader
            title="Forensic Results Dashboard"
            description="Anomaly score + Pillow ELA & NumPy noise telemetry"
            action={
              engineSource === 'backend' ? (
                <PillBadge variant="success">
                  <Server className="h-3 w-3" /> FastAPI Pillow + NumPy
                </PillBadge>
              ) : engineSource === 'local' ? (
                <PillBadge variant="warning">
                  <WifiOff className="h-3 w-3" /> Local Canvas Fallback
                </PillBadge>
              ) : (
                <PillBadge variant="neutral">Ready</PillBadge>
              )
            }
          />

          {!result ? (
            <EmptyState
              icon={<FileSearch className="h-5 w-5" />}
              title="No Image Analyzed"
              description="Upload a JPG, PNG, or WEBP (or load the synthetic demo sample) to inspect EXIF/AI metadata, Error Level Analysis (ELA), and noise variance."
            />
          ) : (
            <div className="space-y-5">
              <div className="grid grid-cols-1 sm:grid-cols-12 gap-4 items-center">
                <div className="sm:col-span-5 flex flex-col items-center justify-center rounded-xl bg-vyra-bg border border-vyra-border p-4">
                  <RiskGauge
                    score={result.heuristicAnomalyScore}
                    classification={result.classification}
                    label="Anomaly Idx"
                  />
                  <p className="text-[11px] text-vyra-muted text-center mt-2">
                    Forensic anomaly index (not definitive deepfake proof)
                  </p>
                </div>

                {backendMetrics ? (
                  <div className="sm:col-span-7 grid grid-cols-2 gap-2.5 text-xs">
                    <div className="rounded-lg bg-vyra-bg border border-vyra-border p-3">
                      <p className="text-[10px] uppercase tracking-wider text-vyra-muted">
                        ELA Mean / P95
                      </p>
                      <p className="font-mono text-base font-semibold text-vyra-text mt-1">
                        {backendMetrics.ela_mean} / {backendMetrics.ela_p95}
                      </p>
                    </div>
                    <div className="rounded-lg bg-vyra-bg border border-vyra-border p-3">
                      <p className="text-[10px] uppercase tracking-wider text-vyra-muted">
                        ELA Spatial CV
                      </p>
                      <p className="font-mono text-base font-semibold text-vyra-text mt-1">
                        {backendMetrics.ela_block_cv}
                      </p>
                    </div>
                    <div className="rounded-lg bg-vyra-bg border border-vyra-border p-3">
                      <p className="text-[10px] uppercase tracking-wider text-vyra-muted">
                        Noise Variance (Laplacian)
                      </p>
                      <p className="font-mono text-base font-semibold text-vyra-text mt-1">
                        {backendMetrics.noise_variance}
                      </p>
                    </div>
                    <div className="rounded-lg bg-vyra-bg border border-vyra-border p-3">
                      <p className="text-[10px] uppercase tracking-wider text-vyra-muted">
                        Noise Spatial CV
                      </p>
                      <p className="font-mono text-base font-semibold text-vyra-text mt-1">
                        {backendMetrics.noise_block_cv}
                      </p>
                    </div>
                    <div className="col-span-2 rounded-lg bg-vyra-bg border border-vyra-border p-3 flex items-center justify-between">
                      <span className="text-[11px] text-vyra-muted">EXIF Tags Inspected</span>
                      <span className="font-mono font-semibold text-vyra-text">
                        {backendMetrics.exif_tags_count} tag(s) · AI matches:{' '}
                        {backendMetrics.ai_metadata_matches.length}
                      </span>
                    </div>
                  </div>
                ) : (
                  <div className="sm:col-span-7 grid grid-cols-2 gap-2.5 text-xs">
                    <div className="rounded-lg bg-vyra-bg border border-vyra-border p-3">
                      <p className="text-[10px] uppercase tracking-wider text-vyra-muted">
                        Noise Variance (σ)
                      </p>
                      <p className="font-mono text-base font-semibold text-vyra-text mt-1">
                        {result.metrics.noiseVariance}
                      </p>
                    </div>
                    <div className="rounded-lg bg-vyra-bg border border-vyra-border p-3">
                      <p className="text-[10px] uppercase tracking-wider text-vyra-muted">
                        Edge Sharpness
                      </p>
                      <p className="font-mono text-base font-semibold text-vyra-text mt-1">
                        {result.metrics.edgeSharpnessIndex}
                      </p>
                    </div>
                    <div className="rounded-lg bg-vyra-bg border border-vyra-border p-3">
                      <p className="text-[10px] uppercase tracking-wider text-vyra-muted">
                        8×8 Block Ratio
                      </p>
                      <p className="font-mono text-base font-semibold text-vyra-text mt-1">
                        {result.metrics.blockBoundaryRatio}
                      </p>
                    </div>
                    <div className="rounded-lg bg-vyra-bg border border-vyra-border p-3">
                      <p className="text-[10px] uppercase tracking-wider text-vyra-muted">
                        Luminance Entropy
                      </p>
                      <p className="font-mono text-base font-semibold text-vyra-text mt-1">
                        {result.metrics.colorEntropy} bits
                      </p>
                    </div>
                    <div className="col-span-2 rounded-lg bg-vyra-bg border border-vyra-border p-3 flex items-center justify-between">
                      <span className="text-[11px] text-vyra-muted">Clipped Black/White Pixels</span>
                      <span className="font-mono font-semibold text-vyra-text">
                        {result.metrics.clippedPixelPercent}%
                      </span>
                    </div>
                  </div>
                )}
              </div>

              {/* Metadata Markers */}
              <div className="rounded-xl bg-vyra-bg border border-vyra-border p-3.5 space-y-2">
                <p className="text-xs font-semibold text-vyra-text">Observed Header & Metadata Markers</p>
                {result.metadataFound.length === 0 && result.softwareSignatures.length === 0 ? (
                  <p className="text-xs text-vyra-muted">
                    No EXIF, XMP, ICC, or AI/editing software strings detected in inspected file headers.
                  </p>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {result.metadataFound.map((m, i) => (
                      <PillBadge key={i} variant="neutral">
                        {m}
                      </PillBadge>
                    ))}
                    {result.softwareSignatures.map((s, i) => (
                      <PillBadge key={`sw-${i}`} variant="warning">
                        Marker: {s}
                      </PillBadge>
                    ))}
                  </div>
                )}
              </div>

              {/* Engine Pipeline Slot */}
              <div className="rounded-xl bg-[#090e15] border border-dashed border-[#14b8a6]/35 p-3.5 flex items-start gap-3">
                <Cpu className="h-4 w-4 text-[#2dd4bf] shrink-0 mt-0.5" />
                <div className="text-xs">
                  <p className="font-semibold text-vyra-text">
                    Forensic Pipeline &amp; ML-Ready Interface
                  </p>
                  <p className="text-[11px] text-vyra-muted mt-0.5 leading-relaxed">
                    Status: <span className="font-mono text-[#2dd4bf]">{result.modelSlotStatus}</span>.
                    Backend uses Pillow JPEG recompression ELA + NumPy Laplacian noise variance and can
                    host a neural classifier (e.g., EfficientNet / ViT) behind the same{' '}
                    <code className="font-mono text-vyra-text">/api/analyze/deepfake</code> endpoint.
                  </p>
                </div>
              </div>
            </div>
          )}
        </Card>
      </div>

      {/* Recommendations */}
      {recommendations.length > 0 && (
        <Card>
          <CardHeader
            title="Forensic Recommendations"
            description="Next steps based on metadata, ELA, and noise variance results"
          />
          <ul className="space-y-2 text-xs text-vyra-text">
            {recommendations.map((rec, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2 rounded-lg bg-vyra-bg border border-vyra-border px-3 py-2.5"
              >
                <CheckCircle2 className="h-4 w-4 text-[#2dd4bf] shrink-0 mt-0.5" />
                <span>{rec}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {/* Detailed Forensic Findings */}
      {result && (
        <Card>
          <CardHeader
            title="Detailed Forensic Findings"
            description={result.disclaimer}
          />
          <div className="divide-y divide-vyra-border/70">
            {result.findings.map((finding) => (
              <div
                key={finding.id}
                className="py-3.5 first:pt-0 last:pb-0 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <CheckStatusBadge status={finding.status} />
                    <span className="text-sm font-medium text-vyra-text">{finding.title}</span>
                    <PillBadge variant="neutral">{finding.category}</PillBadge>
                  </div>
                  <p className="text-xs text-vyra-muted">{finding.detail}</p>
                </div>
                {finding.metric && (
                  <span className="font-mono text-xs text-vyra-text bg-vyra-bg border border-vyra-border px-2.5 py-1 rounded-md shrink-0">
                    {finding.metric}
                  </span>
                )}
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
