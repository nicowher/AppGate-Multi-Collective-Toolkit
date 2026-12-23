# Third-party notices

## appgate/sdpctl

Parts of `app/api/sdpctl_trust.py` are ported from sdpctl (https://github.com/appgate/sdpctl): `httpTransport` in `pkg/factory/http.go`, and `ReadPemFile` and `CertificateDetails` in `pkg/configuration/configuration.go`.

Menu 7's reboot order and waits follow sdpctl's `appliance upgrade complete`: `app/core/stig_plan.py` ports the batch plan (`NewUpgradePlan`, `calculateBatches`, `createBatches` in `pkg/appliance/upgrade.go`), and `app/api/inventory.py` (`set_maintenance`, `wait_change`, `appliance_state`) and `app/tools/stig.py` follow its maintenance-mode, change and ready-state handling (`pkg/appliance/api.go`, `pkg/appliance/change/change.go`, `pkg/appliance/status.go`, `pkg/appliance/functions.go`).

```
MIT License

Copyright (c) AppGate Cybersecurity, Inc

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
