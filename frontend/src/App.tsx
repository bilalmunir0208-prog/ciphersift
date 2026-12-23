import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AppLayout } from './components/layout/AppLayout';
import { AppProvider } from './hooks/useAppContext';
import { ToastProvider } from './hooks/useToast';
import { Dashboard } from './pages/Dashboard';
import { DeepfakeDetector } from './pages/DeepfakeDetector';
import { EmailAnalyzer } from './pages/EmailAnalyzer';
import { EncryptionLab } from './pages/EncryptionLab';
import { HashGenerator } from './pages/HashGenerator';
import { History } from './pages/History';
import { PhishingDetector } from './pages/PhishingDetector';
import { Settings } from './pages/Settings';
import { SteganographyLab } from './pages/SteganographyLab';
import { URLAnalyzer } from './pages/URLAnalyzer';
import { WebRTCDetector } from './pages/WebRTCDetector';

export function App() {
  return (
    <AppProvider>
      <ToastProvider>
        <BrowserRouter>
          <Routes>
            <Route element={<AppLayout />}>
              <Route path="/" element={<Dashboard />} />
              <Route path="/phishing" element={<PhishingDetector />} />
              <Route path="/url-analyzer" element={<URLAnalyzer />} />
              <Route path="/email-analyzer" element={<EmailAnalyzer />} />
              <Route path="/steganography" element={<SteganographyLab />} />
              <Route path="/deepfake" element={<DeepfakeDetector />} />
              <Route path="/webrtc" element={<WebRTCDetector />} />
              <Route path="/hash-generator" element={<HashGenerator />} />
              <Route path="/encryption" element={<EncryptionLab />} />
              <Route path="/history" element={<History />} />
              <Route path="/settings" element={<Settings />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </ToastProvider>
    </AppProvider>
  );
}

export default App;
