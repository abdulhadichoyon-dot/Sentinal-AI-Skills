import type { ReactNode } from 'react';
export const metadata = { title: 'Sentinel AI', description: 'Universal defensive security command center' };
export default function RootLayout({ children }: { children: ReactNode }) { return <html lang="en"><body style={{margin:0,background:'#090b10',color:'#f4f0e8',fontFamily:'Inter,system-ui,sans-serif'}}>{children}</body></html>; }
