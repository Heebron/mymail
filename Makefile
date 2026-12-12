GO ?= go
UPX ?= upx
REGISTRY ?= nexus.thepratts.info/pratt-registry
IMAGE ?= pratt/mymail
IMAGE_TAG := $(REGISTRY)/$(IMAGE)
SPAMD_IMAGE ?= pratt/mymail-spamd
SPAMD_IMAGE_TAG := $(REGISTRY)/$(SPAMD_IMAGE)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || printf 'devel')
BUILT_ON ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
MYMAIL_TEST_SENDER ?= test-sender@example.test
MYMAIL_TEST_USERNAME ?= test-user
MYMAIL_TEST_ADDRESS ?= test-user@mail.example.test
DIST_DIR ?= dist

BINARIES := mymail mymail-send mymail-password mymail-dkim
UPX_FLAGS ?= --best --lzma
BUILD_INPUTS := $(shell find . -path ./$(DIST_DIR) -prune -o -name '*.go' -print) go.mod go.sum
VERSION_STAMP_DEP := $(shell if [ "$$(cat .mymail-version 2>/dev/null)" != "$(VERSION)" ]; then printf '.mymail-version'; fi)

.PHONY: all build generate image push spamd-image spamd-push compress compress-mymail windows mac raspberry-pi risc-v test vet fmt clean FORCE

all: build

build: $(BINARIES)

push: mymail-push spamd-push
	@echo pushing both images

mymail-image: compress-mymail
	docker build --tag $(IMAGE_TAG) .

mymail-push: mymail-image
	docker push $(IMAGE_TAG)

spamd-image:
	docker build --file spamd/Dockerfile --tag $(SPAMD_IMAGE_TAG) .

spamd-push: spamd-image
	docker push $(SPAMD_IMAGE_TAG)

FORCE:

.mymail-version: FORCE
	@printf '%s\n' "$(VERSION)" | cmp -s - $@ || printf '%s\n' "$(VERSION)" > $@

mymail: $(BUILD_INPUTS) $(VERSION_STAMP_DEP)
	GOWORK=off CGO_ENABLED=0 GOOS=linux $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION) -X main.builtOn=$(BUILT_ON)" -o $@ ./cmd/mymail

mymail-send: $(BUILD_INPUTS)
	GOWORK=off $(GO) build -o $@ ./cmd/mymail-send

mymail-password: $(BUILD_INPUTS)
	GOWORK=off $(GO) build -o $@ ./cmd/mymail-password

mymail-dkim: $(BUILD_INPUTS)
	GOWORK=off $(GO) build -o $@ ./cmd/mymail-dkim

windows:
	@mkdir -p $(DIST_DIR)/windows
	GOWORK=off GOOS=windows GOARCH=amd64 $(GO) build -ldflags "-X main.version=$(VERSION) -X main.builtOn=$(BUILT_ON)" -o $(DIST_DIR)/windows/mymail.exe ./cmd/mymail
	GOWORK=off GOOS=windows GOARCH=amd64 $(GO) build -o $(DIST_DIR)/windows/mymail-send.exe ./cmd/mymail-send
	GOWORK=off GOOS=windows GOARCH=amd64 $(GO) build -o $(DIST_DIR)/windows/mymail-password.exe ./cmd/mymail-password
	GOWORK=off GOOS=windows GOARCH=amd64 $(GO) build -o $(DIST_DIR)/windows/mymail-dkim.exe ./cmd/mymail-dkim

mac:
	@mkdir -p $(DIST_DIR)/mac
	GOWORK=off GOOS=darwin GOARCH=amd64 $(GO) build -ldflags "-X main.version=$(VERSION) -X main.builtOn=$(BUILT_ON)" -o $(DIST_DIR)/mac/mymail ./cmd/mymail
	GOWORK=off GOOS=darwin GOARCH=amd64 $(GO) build -o $(DIST_DIR)/mac/mymail-send ./cmd/mymail-send
	GOWORK=off GOOS=darwin GOARCH=amd64 $(GO) build -o $(DIST_DIR)/mac/mymail-password ./cmd/mymail-password
	GOWORK=off GOOS=darwin GOARCH=amd64 $(GO) build -o $(DIST_DIR)/mac/mymail-dkim ./cmd/mymail-dkim

raspberry-pi:
	@mkdir -p $(DIST_DIR)/raspberry-pi
	GOWORK=off GOOS=linux GOARCH=arm GOARM=7 $(GO) build -ldflags "-X main.version=$(VERSION) -X main.builtOn=$(BUILT_ON)" -o $(DIST_DIR)/raspberry-pi/mymail ./cmd/mymail
	GOWORK=off GOOS=linux GOARCH=arm GOARM=7 $(GO) build -o $(DIST_DIR)/raspberry-pi/mymail-send ./cmd/mymail-send
	GOWORK=off GOOS=linux GOARCH=arm GOARM=7 $(GO) build -o $(DIST_DIR)/raspberry-pi/mymail-password ./cmd/mymail-password
	GOWORK=off GOOS=linux GOARCH=arm GOARM=7 $(GO) build -o $(DIST_DIR)/raspberry-pi/mymail-dkim ./cmd/mymail-dkim

risc-v:
	@mkdir -p $(DIST_DIR)/risc-v
	GOWORK=off GOOS=linux GOARCH=riscv64 $(GO) build -ldflags "-X main.version=$(VERSION) -X main.builtOn=$(BUILT_ON)" -o $(DIST_DIR)/risc-v/mymail ./cmd/mymail
	GOWORK=off GOOS=linux GOARCH=riscv64 $(GO) build -o $(DIST_DIR)/risc-v/mymail-send ./cmd/mymail-send
	GOWORK=off GOOS=linux GOARCH=riscv64 $(GO) build -o $(DIST_DIR)/risc-v/mymail-password ./cmd/mymail-password
	GOWORK=off GOOS=linux GOARCH=riscv64 $(GO) build -o $(DIST_DIR)/risc-v/mymail-dkim ./cmd/mymail-dkim

define upx_compress
	@command -v $(UPX) >/dev/null 2>&1 || { echo "error: $(UPX) is required for compression" >&2; exit 1; }
	@for binary in $(1); do \
		if $(UPX) -q -t "$$binary" >/dev/null 2>&1; then \
			echo "$$binary is already compressed"; \
		else \
			$(UPX) $(UPX_FLAGS) "$$binary" || exit $$?; \
		fi; \
	done
endef

compress: build
	$(call upx_compress,$(BINARIES))

compress-mymail: mymail
	$(call upx_compress,mymail)

test:
	MYMAIL_TEST_SENDER="$(MYMAIL_TEST_SENDER)" MYMAIL_TEST_USERNAME="$(MYMAIL_TEST_USERNAME)" MYMAIL_TEST_ADDRESS="$(MYMAIL_TEST_ADDRESS)" GOWORK=off $(GO) test -race ./...

generate:
	GOWORK=off $(GO) generate ./...

vet:
	GOWORK=off $(GO) vet ./...

fmt:
	GOWORK=off $(GO) fmt ./...

clean:
	rm -f $(BINARIES)
	rm -f .mymail-version
	rm -rf $(DIST_DIR)