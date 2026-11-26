import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "LarpIt — Persistent Cross-Device Content Transfer",
  description:
    "Fast, byte-accurate persistent content and code transfer across devices using short retrieval codes.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-zinc-950 text-zinc-100 antialiased selection:bg-zinc-200 selection:text-zinc-950">
        {children}
      </body>
    </html>
  );
}
