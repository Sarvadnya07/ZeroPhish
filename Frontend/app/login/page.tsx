"use client";
import React, { Suspense, useState } from "react";
import { SignIn, SignUp } from "@clerk/nextjs";
import { Shield } from "lucide-react";
import { BRAND_TOKENS } from "@/lib/design-tokens";

const clerkAppearance = {
  elements: {
    card: "bg-[#111827] border border-[#263449] shadow-2xl rounded-xl",
    headerTitle: "text-[#F8FAFC] text-lg font-bold",
    headerSubtitle: "text-[#94A3B8] text-xs",
    socialButtonsBlockButton:
      "border border-[#334155] bg-[#172235] hover:bg-[#1E293B] text-[#F8FAFC]",
    formButtonPrimary:
      "bg-[#22D3EE] hover:bg-[#22D3EE]/90 text-[#0B1120] font-semibold text-sm",
    formFieldLabel: "text-[#94A3B8] text-xs font-medium",
    formFieldInput:
      "bg-[#172235] border-[#334155] text-[#F8FAFC] focus:border-[#22D3EE]",
    footerActionLink: "text-[#22D3EE] hover:text-[#22D3EE]/80",
    dividerLine: "bg-[#263449]",
    dividerText: "text-[#94A3B8]",
  },
};

function AuthComponent() {
  const [isSignUp, setIsSignUp] = useState(false);

  return (
    <div className="min-h-screen bg-zp-bg flex items-center justify-center p-4">
      <div className="absolute inset-0 overflow-hidden pointer-events-none">
        <div className="absolute -top-40 -left-40 w-96 h-96 bg-zp-cyan/10 rounded-full blur-3xl" />
        <div className="absolute -bottom-40 -right-40 w-96 h-96 bg-zp-blue/10 rounded-full blur-3xl" />
      </div>

      <div className="relative w-full max-w-md flex flex-col items-center">
        {/* Logo Header */}
        <div className="flex flex-col items-center mb-6">
          <div className="w-14 h-14 rounded-2xl border border-zp-cyan/30 bg-zp-container flex items-center justify-center mb-3 shadow-lg">
            <Shield className="w-7 h-7 text-zp-cyan" />
          </div>
          <h1 className="text-2xl font-bold text-zp-textPrimary tracking-tight">{BRAND_TOKENS.name}</h1>
          <p className="text-xs text-zp-textSecondary mt-1">{BRAND_TOKENS.subtitle} · Identity &amp; Access</p>
        </div>

        {/* Mode Toggle */}
        <div className="flex rounded-lg bg-zp-surface border border-zp-outlineVariant p-1 mb-6 w-full max-w-sm">
          <button
            type="button"
            onClick={() => setIsSignUp(false)}
            className={`flex-1 py-1.5 text-xs font-semibold rounded-md transition-colors ${
              !isSignUp
                ? "bg-zp-cyan/15 text-zp-cyan border border-zp-cyan/30"
                : "text-zp-textSecondary hover:text-zp-textPrimary"
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => setIsSignUp(true)}
            className={`flex-1 py-1.5 text-xs font-semibold rounded-md transition-colors ${
              isSignUp
                ? "bg-zp-cyan/15 text-zp-cyan border border-zp-cyan/30"
                : "text-zp-textSecondary hover:text-zp-textPrimary"
            }`}
          >
            Create Account
          </button>
        </div>

        {/* Clerk Auth Card */}
        <div className="w-full flex justify-center">
          {isSignUp ? (
            <SignUp
              routing="hash"
              appearance={clerkAppearance}
              fallbackRedirectUrl="/dashboard"
            />
          ) : (
            <SignIn
              routing="hash"
              appearance={clerkAppearance}
              fallbackRedirectUrl="/dashboard"
            />
          )}
        </div>
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense
      fallback={
        <div className="min-h-screen bg-zp-bg flex items-center justify-center p-4">
          <div className="w-8 h-8 border-2 border-zp-cyan border-t-transparent rounded-full animate-spin" />
        </div>
      }
    >
      <AuthComponent />
    </Suspense>
  );
}
