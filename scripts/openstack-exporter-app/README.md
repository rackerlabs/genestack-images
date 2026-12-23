# OpenStack API exporter probe configuration

The exporter reads the `services` list from `/etc/openstack-exporter/probe_target.yaml`.
By default, a probe follows redirects and reports `openstack_api_up=1` for an HTTP response from 200 through 299.

To check the endpoint's initial response against an explicit list, set
`expected_status_codes` on the probe. Use a nonempty YAML list of integers from
100 to 599. The exporter reports the probe up only when the response code is in
the list. It uses the HTTP status alone and reports request failures as down.

```yaml
services:
  - name: heat-cfn-api
    endpoint: http://heat-cfn.openstack.svc.cluster.local:8000/
    expected_status_codes: [300]
```
