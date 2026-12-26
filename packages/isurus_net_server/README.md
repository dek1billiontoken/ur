# isurus_net_server

Pure Isurus package providing validated C10K server configuration (`ServerConfig`), Kubernetes/LB probe lifecycle state machine (`LifecyclePhase` -> `/healthz` & `/readyz` 200/503), exact/prefix route matching, drain budget calculations, and C10K per-connection RAM estimation.
