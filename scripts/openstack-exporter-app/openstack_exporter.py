# Openstack API Exporter
import os
import time
import yaml
from datetime import datetime
from keystoneauth1.identity import v3
from keystoneauth1 import session
from openstack import connection
from prometheus_client import Gauge, Histogram, start_http_server
import requests
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

OPENSTACK_UP = Gauge('openstack_api_up', 'API availability', ['service', 'endpoint'])
LATENCY = Histogram('openstack_api_latency_seconds', 'API latency', ['service'])

def load_services(config_path):
    try:
        with open(config_path, 'r') as f:
            services = yaml.safe_load(f)['services']
        probes = []
        for service in services:
            name = service['name']
            codes = service.get('expected_status_codes')
            if 'expected_status_codes' in service and (
                not isinstance(codes, list)
                or not codes
                or any(type(code) is not int or not 100 <= code <= 599 for code in codes)
            ):
                raise ValueError(f"{name}: expected_status_codes must be a nonempty list of integers from 100 to 599")
            probes.append((name, service['endpoint'], codes))
        return probes
    except Exception as e:
        logger.error(f"Failed to load config: {e}")
        return []

def check_service_status(service_name, endpoint, sess, expected_status_codes=None):
    try:
        start = time.time()
        response = requests.get(
            endpoint,
            headers={"X-Auth-Token": sess.get_token()},
            timeout=5,
            allow_redirects=expected_status_codes is None,
        )
        latency = time.time() - start
        code = response.status_code
        if expected_status_codes is None:
            available = 200 <= code < 300
        else:
            available = code in expected_status_codes
        status = int(available)
        OPENSTACK_UP.labels(service=service_name, endpoint=endpoint).set(status)
        LATENCY.labels(service=service_name).observe(latency)
        logger.log(logging.INFO if available else logging.WARNING,
                   "%s probe returned HTTP %d (up=%d)", service_name, code, status)
    except Exception as e:
        OPENSTACK_UP.labels(service=service_name, endpoint=endpoint).set(0)
        LATENCY.labels(service=service_name).observe(0)
        logger.error(f"{datetime.now()} ERROR: {service_name} - {e}")

def main():
    port = int(os.environ.get('EXPORTER_PORT', 49152))
    config_path = '/etc/openstack-exporter/probe_target.yaml'

    start_http_server(port)
    logger.info(f"Prometheus metrics available at http://0.0.0.0:{port}/metrics")

    auth = v3.Password(
        auth_url=os.getenv('AUTH_URL'),
        username=os.getenv('USERNAME'),
        password=os.getenv('PASSWORD'),
        user_domain_name=os.getenv('USER_DOMAIN_NAME', 'Default'),
        project_name=os.getenv('PROJECT_NAME', 'admin'),
        project_domain_name=os.getenv('PROJECT_DOMAIN_NAME', 'Default')
    )
    sess = session.Session(auth=auth)

    services = load_services(config_path)
    if not services:
        logger.error("No services loaded, exiting.")
        return
    while True:
        for service_name, endpoint, expected_status_codes in services:
            check_service_status(service_name, endpoint, sess, expected_status_codes)
        time.sleep(15)  # Check every 15 seconds

if __name__ == "__main__":
    main()

