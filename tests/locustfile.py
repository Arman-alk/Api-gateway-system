"""Locust performance benchmark: Sustained 200 RPS target."""

import os

from locust import FastHttpUser, between, task


class QuotaGuardUser(FastHttpUser):
    """Simulates a valid API consumer hitting GET /v1/quote at target RPS."""

    wait_time = between(0, 0)  # No wait — drive maximum load

    # Set via LOCUST_API_KEY environment variable before running
    api_key = os.getenv("LOCUST_API_KEY", "qg_live_000000000000_placeholder_replace_me")

    @task(10)
    def get_quote(self) -> None:
        with self.client.get(
            "/v1/quote",
            headers={"X-API-Key": self.api_key},
            catch_response=True,
            name="/v1/quote",
        ) as response:
            if response.status_code == 200:
                response.success()
            elif response.status_code == 429:
                # Rate limited — expected at high RPS; not a failure
                response.success()
            else:
                response.failure(f"Unexpected status: {response.status_code}")

    @task(1)
    def health_check(self) -> None:
        with self.client.get("/health", catch_response=True) as response:
            if response.status_code == 200:
                response.success()
            else:
                response.failure(f"Health check failed: {response.status_code}")
