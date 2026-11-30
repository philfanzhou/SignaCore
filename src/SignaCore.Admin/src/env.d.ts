/// <reference types="vite/client" />

export {}

declare global {
  interface Window {
    /** Injected by the backend at runtime from the app.title setting, or APP_TITLE on the bootstrap host (see Host/AdminSpa.cs). */
    __APP_TITLE__?: string
  }
}
