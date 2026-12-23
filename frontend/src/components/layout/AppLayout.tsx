import React, { useState } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import { motion } from 'framer-motion';
import { AuthModal } from '../auth/AuthModal';
import { Sidebar } from './Sidebar';
import { TopHeader } from './TopHeader';

export function AppLayout() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const location = useLocation();

  return (
    <div className="min-h-screen flex bg-vyra-bg text-vyra-text">
      <Sidebar mobileOpen={mobileOpen} onCloseMobile={() => setMobileOpen(false)} />
      <div className="flex-1 flex flex-col min-w-0">
        <TopHeader onOpenMobile={() => setMobileOpen(true)} />
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          <motion.div
            key={location.pathname}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.18, ease: 'easeOut' }}
          >
            <Outlet />
          </motion.div>
        </main>
        <footer className="border-t border-vyra-border bg-vyra-bg/80 px-4 sm:px-6 lg:px-8 py-4">
          <div className="max-w-[1440px] w-full mx-auto flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-vyra-muted">
            <p>
              <span className="font-semibold text-vyra-text">
                Cipher<span className="text-[#14b8a6]">Sift</span>
              </span>{' '}
              — Cyber Threat Intelligence &amp; Digital Forensics Platform
            </p>
            <p className="text-[11px]">© {new Date().getFullYear()} CipherSift. Local Browser Sandbox.</p>
          </div>
        </footer>
      </div>
      <AuthModal />
    </div>
  );
}
