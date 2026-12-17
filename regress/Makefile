# regress - Regression tests for objd
# ISC License
#
# 28-scale.sh is manual. It writes /usr/obj and runs from 2 bytes to 4 GiB.

.include <bsd.own.mk>

REGRESS_SCRIPTS=00-build.sh 01-unit-libstash.sh 02-imsg-smoke.sh 03-rclone-basic.sh 04-sigv4.sh 05-edges.sh 09-twodisk.sh 10-listbuckets-deletebucket.sh 11-minowctl.sh 13-privdrop.sh 14-list-v1-v2.sh 15-aws-chunked.sh 16-proctitle.sh 17-imsg.sh 18-supervise.sh 19-connlog.sh 20-durable.sh 21-pool.sh 22-default-user.sh 23-syslog.sh 24-idle.sh 25-xfer.sh 26-client-ops.sh 27-catalog.sh 29-v3.sh 30-objctl.sh

all:
	@true

clean:
	rm -f *.core *.core.*

regress:
	@for script in ${REGRESS_SCRIPTS}; do \
		echo "=== Running $$script ==="; \
		cd ${.CURDIR} && sh $$script || exit 1; \
	done

.PHONY: regress