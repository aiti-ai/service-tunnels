#!/usr/bin/env node
// bin/st-demo-service.mjs - stable exec entry for service managers (systemd unit /
// launchd plist / schtasks action / supervisord program all point here). A long-running
// process with a fixed entry satisfies st register's launch sampling and rollback capital.
import { startDemoService } from "../service.mjs";

startDemoService();
