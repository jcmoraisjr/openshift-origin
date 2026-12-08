package router

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	g "github.com/onsi/ginkgo/v2"
	o "github.com/onsi/gomega"
	routev1client "github.com/openshift/client-go/route/clientset/versioned"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apiserver/pkg/storage/names"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/retry"
	"k8s.io/kubernetes/test/e2e/framework"
	e2eoutput "k8s.io/kubernetes/test/e2e/framework/pod/output"
	"k8s.io/kubernetes/test/utils/image"
	"k8s.io/utils/ptr"

	routev1 "github.com/openshift/api/route/v1"

	exutil "github.com/openshift/origin/test/extended/util"
)

// dcmCertTest holds the state of a single route certificate test: the backend and how to reach the router.
type dcmCertTest struct {
	ctx           context.Context
	oc            *exutil.CLI
	kubeClient    kubernetes.Interface
	routeClient   routev1client.Interface
	execPod       execPodRef
	routeSelector labels.Set
	termination   routev1.TLSTerminationType
	serviceName   string
	servers       []string
	timeout       time.Duration
}

// newDCMCertTest creates a backend compatible with the provided termination: HTTP for edge, and HTTPS
// using a service serving certificate for reencrypt, so the default destination CA validates it.
func newDCMCertTest(ctx context.Context, oc *exutil.CLI, execPod execPodRef, routeSelector labels.Set, termination routev1.TLSTerminationType, timeout time.Duration) *dcmCertTest {
	kubeClient := oc.AdminKubeClient()
	routeClient := oc.AdminRouteClient()
	t := &dcmCertTest{
		ctx:           ctx,
		kubeClient:    kubeClient,
		routeClient:   routeClient,
		execPod:       execPod,
		routeSelector: routeSelector,
		termination:   termination,
		serviceName:   "backend-" + string(termination),
		timeout:       timeout,
	}
	g.By(fmt.Sprintf("creating the %s backend", termination))
	servers, err := createHostnameBackend(ctx, oc, t.serviceName, termination == routev1.TLSTerminationReencrypt, t.timeout)
	o.Expect(err).NotTo(o.HaveOccurred())
	o.Expect(servers).NotTo(o.BeEmpty())
	t.servers = servers
	return t
}

// createHostnameBackend creates a single replica deployment and its service, responding its pod name on the
// /hostname path. A secure backend serves HTTPS with a service serving certificate. It returns the pod names.
func createHostnameBackend(ctx context.Context, oc *exutil.CLI, name string, secure bool, timeout time.Duration) ([]string, error) {
	kubeClient := oc.AdminKubeClient()
	ns := oc.Namespace()
	podLabels := map[string]string{"app": name}

	port := int32(8080)
	args := []string{"netexec", "--http-port=" + strconv.Itoa(int(port))}
	svcAnnotations := map[string]string{}
	var volumes []corev1.Volume
	var mounts []corev1.VolumeMount
	if secure {
		port = 8443
		certSecret := name + "-serving-cert"
		args = []string{"netexec", "--http-port=" + strconv.Itoa(int(port)), "--tls-cert-file=/etc/serving-cert/tls.crt", "--tls-private-key-file=/etc/serving-cert/tls.key"}
		svcAnnotations["service.beta.openshift.io/serving-cert-secret-name"] = certSecret
		volumes = []corev1.Volume{{Name: "cert", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: certSecret}}}}
		mounts = []corev1.VolumeMount{{Name: "cert", MountPath: "/etc/serving-cert", ReadOnly: true}}
	}

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Annotations: svcAnnotations},
		Spec: corev1.ServiceSpec{
			Selector: podLabels,
			Ports:    []corev1.ServicePort{{Name: "web", Port: port, TargetPort: intstr.FromInt32(port), Protocol: corev1.ProtocolTCP}},
		},
	}
	if _, err := kubeClient.CoreV1().Services(ns).Create(ctx, svc, metav1.CreateOptions{}); err != nil {
		return nil, err
	}

	deploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To[int32](1),
			Selector: &metav1.LabelSelector{MatchLabels: podLabels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: podLabels},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:         "backend",
						Image:        image.GetE2EImage(image.Agnhost),
						Args:         args,
						Ports:        []corev1.ContainerPort{{ContainerPort: port, Protocol: corev1.ProtocolTCP}},
						VolumeMounts: mounts,
					}},
					Volumes: volumes,
				},
			},
		},
	}
	if _, err := kubeClient.AppsV1().Deployments(ns).Create(ctx, deploy, metav1.CreateOptions{}); err != nil {
		return nil, err
	}

	timeoutStr := fmt.Sprintf("%ds", int(timeout.Seconds()))
	if err := oc.Run("wait").Args("--for", "jsonpath={.status.readyReplicas}=1", "--timeout", timeoutStr, "deployment/"+name).Execute(); err != nil {
		return nil, err
	}

	pods, err := kubeClient.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: labels.FormatLabels(podLabels)})
	if err != nil {
		return nil, err
	}
	var servers []string
	for _, pod := range pods.Items {
		if pod.DeletionTimestamp == nil {
			servers = append(servers, pod.Name)
		}
	}
	slices.Sort(servers)
	framework.Logf("backend %s servers: %v", name, servers)
	return servers, nil
}

// newHost generates a unique hostname, whose prefix is also used as the route name.
func (t *dcmCertTest) newHost(prefix string) string {
	return names.SimpleNameGenerator.GenerateName(prefix+"-") + ".local"
}

// routeNameFromHost derives the route name from a hostname created by newHost().
func (*dcmCertTest) routeNameFromHost(host string) string {
	return host[:len(host)-len(".local")]
}

// createRoute creates a route for the provided host, using the test termination, and customized by the optional callbacks.
func (t *dcmCertTest) createRoute(host string, mutate ...func(route *routev1.Route)) {
	route := &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: t.oc.Namespace(),
			Name:      t.routeNameFromHost(host),
			Labels:    t.routeSelector,
		},
		Spec: routev1.RouteSpec{
			Host: host,
			To:   routev1.RouteTargetReference{Kind: "Service", Name: t.serviceName},
			TLS:  &routev1.TLSConfig{Termination: t.termination},
		},
	}
	for _, m := range mutate {
		m(route)
	}
	_, err := t.routeClient.RouteV1().Routes(route.Namespace).Create(t.ctx, route, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred())
}

// updateRoute updates the route of the provided host under a RetryOnConflict() callback.
func (t *dcmCertTest) updateRoute(host string, mutate func(route *routev1.Route)) {
	routes := t.routeClient.RouteV1().Routes(t.oc.Namespace())
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		route, err := routes.Get(t.ctx, t.routeNameFromHost(host), metav1.GetOptions{})
		if err != nil {
			return err
		}
		mutate(route)
		_, err = routes.Update(t.ctx, route, metav1.UpdateOptions{})
		return err
	})
	o.Expect(err).NotTo(o.HaveOccurred())
}

// createCertSecret creates a TLS secret with the provided chain, and grants the router access to it, as
// required by external certificates.
func (t *dcmCertTest) createCertSecret(secretName string, chain *testCertChain) {
	ns := t.oc.Namespace()
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: secretName},
		Type:       corev1.SecretTypeTLS,
		StringData: chain.secretData(),
	}
	_, err := t.kubeClient.CoreV1().Secrets(ns).Create(t.ctx, secret, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred())

	_, err = t.kubeClient.RbacV1().Roles(ns).Create(t.ctx, generateSecretReaderRole(ns, secretName), metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred())
	_, err = t.kubeClient.RbacV1().RoleBindings(ns).Create(t.ctx, generateRouterRoleBinding(ns), metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred())
	o.Expect(waitForRouterSecretAccess(t.oc, ns, secretName)).To(o.Succeed())
}

// updateCertSecret replaces the content of a TLS secret with the provided chain.
func (t *dcmCertTest) updateCertSecret(secretName string, chain *testCertChain) {
	secrets := t.kubeClient.CoreV1().Secrets(t.oc.Namespace())
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		secret, err := secrets.Get(t.ctx, secretName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		secret.Data = nil
		secret.StringData = chain.secretData()
		_, err = secrets.Update(t.ctx, secret, metav1.UpdateOptions{})
		return err
	})
	o.Expect(err).NotTo(o.HaveOccurred())
}

// eventuallyTrustedBy waits until the router serves, for the provided host, a certificate chain that validates
// against the root CA of the provided chain, and proxies the request to the backend.
func (t *dcmCertTest) eventuallyTrustedBy(host string, chain *testCertChain) {
	o.Eventually(func(g o.Gomega) {
		code, output, err := execPodReadURLWithCA(t.execPod, host, "/hostname", chain.rootPEM)
		g.Expect(err).NotTo(o.HaveOccurred())
		g.Expect(code).To(o.Equal(http.StatusOK))
		g.Expect(output).To(o.BeElementOf(t.servers))
	}).WithTimeout(t.timeout).WithPolling(time.Second).Should(o.Succeed(), "host %s is not trusted by root %q", host, chain.rootCN)
}

// eventuallyNotTrustedBy waits until the certificate chain served for the provided host fails to validate
// against the root CA of the provided chain.
func (t *dcmCertTest) eventuallyNotTrustedBy(host string, chain *testCertChain) {
	o.Eventually(func(g o.Gomega) {
		_, _, err := execPodReadURLWithCA(t.execPod, host, "/hostname", chain.rootPEM)
		g.Expect(isCurlError(err, curlPeerVerificationError)).To(o.BeTrue(), "expected a certificate verification failure, got: %v", err)
	}).WithTimeout(t.timeout).WithPolling(time.Second).Should(o.Succeed(), "host %s is still trusted by root %q", host, chain.rootCN)
}

// haproxyPID returns the PID reported by the running HAProxy. Comparing it before and after a change is a
// precise way to ensure that the change was applied dynamically, since any reload starts a new process.
func (t *dcmCertTest) haproxyPID() int {
	pid, err := t.getHAProxyPID(t.execPod)
	o.Expect(err).NotTo(o.HaveOccurred())
	return pid
}

// expectSameHAProxyPID asserts that HAProxy wasn't reloaded since the provided PID was taken.
func (t *dcmCertTest) expectSameHAProxyPID(pid int, format string, args ...any) {
	o.Expect(t.haproxyPID()).To(o.Equal(pid), "HAProxy reloaded after %s", fmt.Sprintf(format, args...))
}

// eventuallyNewHAProxyPID waits for HAProxy to report a PID distinct from the provided one, and returns the new PID.
func (t *dcmCertTest) eventuallyNewHAProxyPID(pid int, format string, args ...any) int {
	var newPID int
	o.Eventually(func(g o.Gomega) {
		var err error
		newPID, err = t.getHAProxyPID(t.execPod)
		g.Expect(err).NotTo(o.HaveOccurred())
		g.Expect(newPID).NotTo(o.Equal(pid))
	}).WithTimeout(t.timeout).WithPolling(time.Second).Should(o.Succeed(), "HAProxy did not reload after %s", fmt.Sprintf(format, args...))
	return newPID
}

// getHAProxyPID returns the PID reported by the running HAProxy. Errors are returned instead of asserted, since
// the HAProxy socket can be briefly unavailable during a reload.
func (*dcmCertTest) getHAProxyPID(execPod execPodRef) (int, error) {
	cmd := "echo show info | socat - /var/lib/haproxy/run/haproxy.sock | sed -n 's/Pid: //p'"
	pidStr, err := e2eoutput.RunHostCmd(execPod.Namespace, execPod.Name, cmd)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(pidStr))
	if err != nil {
		return 0, fmt.Errorf("failed parsing HAProxy PID from %q: %w", pidStr, err)
	}
	return pid, nil
}

// testCertChain is a root CA, an intermediate CA and a leaf certificate, all of them unique, so the root CA
// identifies the certificate being served.
type testCertChain struct {
	rootCN          string
	rootPEM         string
	intermediatePEM string
	leafPEM         string
	keyPEM          string

	// kept to cross-sign the intermediate CA, see crossSign()
	intermediateKey      *ecdsa.PrivateKey
	intermediateTemplate *x509.Certificate
}

// newTestCertChain creates a new chain whose leaf certificate is valid for the provided hosts.
func newTestCertChain(hosts ...string) *testCertChain {
	rootCN := names.SimpleNameGenerator.GenerateName("dcm-e2e-root-")
	rootTemplate := newCATemplate(rootCN)
	rootKey := newTestKey()
	root := signTestCert(rootTemplate, rootTemplate, rootKey, rootKey)

	intermediateTemplate := newCATemplate(names.SimpleNameGenerator.GenerateName("dcm-e2e-intermediate-"))
	intermediateKey := newTestKey()
	intermediate := signTestCert(intermediateTemplate, root, intermediateKey, rootKey)

	leafTemplate := &x509.Certificate{
		SerialNumber: newTestSerial(),
		Subject:      pkix.Name{CommonName: hosts[0]},
		DNSNames:     hosts,
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafKey := newTestKey()
	leaf := signTestCert(leafTemplate, intermediate, leafKey, intermediateKey)

	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	o.Expect(err).NotTo(o.HaveOccurred())

	return &testCertChain{
		rootCN:               rootCN,
		rootPEM:              encodeTestPEM("CERTIFICATE", root.Raw),
		intermediatePEM:      encodeTestPEM("CERTIFICATE", intermediate.Raw),
		leafPEM:              encodeTestPEM("CERTIFICATE", leaf.Raw),
		keyPEM:               encodeTestPEM("EC PRIVATE KEY", keyDER),
		intermediateKey:      intermediateKey,
		intermediateTemplate: intermediateTemplate,
	}
}

// crossSign returns a copy of the chain whose intermediate CA, keeping its subject and key, is issued by a new
// root CA. The leaf certificate and key are kept, so only the CA chain and the root CA differ.
func (c *testCertChain) crossSign() *testCertChain {
	rootCN := names.SimpleNameGenerator.GenerateName("dcm-e2e-crossroot-")
	rootTemplate := newCATemplate(rootCN)
	rootKey := newTestKey()
	root := signTestCert(rootTemplate, rootTemplate, rootKey, rootKey)

	intermediateTemplate := *c.intermediateTemplate
	intermediateTemplate.SerialNumber = newTestSerial()
	intermediate := signTestCert(&intermediateTemplate, root, c.intermediateKey, rootKey)

	cross := *c
	cross.rootCN = rootCN
	cross.rootPEM = encodeTestPEM("CERTIFICATE", root.Raw)
	cross.intermediatePEM = encodeTestPEM("CERTIFICATE", intermediate.Raw)
	return &cross
}

// applyInline configures the chain as the inline certificate of the route.
func (c *testCertChain) applyInline(route *routev1.Route) {
	route.Spec.TLS.Certificate = c.leafPEM
	route.Spec.TLS.Key = c.keyPEM
	route.Spec.TLS.CACertificate = c.intermediatePEM
}

// clearInlineCertificate removes the inline certificate, key and CA chain from the route.
func (*testCertChain) clearInlineCertificate(route *routev1.Route) {
	route.Spec.TLS.Certificate = ""
	route.Spec.TLS.Key = ""
	route.Spec.TLS.CACertificate = ""
}

// secretData returns the chain in the kubernetes.io/tls secret format.
func (c *testCertChain) secretData() map[string]string {
	return map[string]string{
		corev1.TLSCertKey:       c.leafPEM + c.intermediatePEM,
		corev1.TLSPrivateKeyKey: c.keyPEM,
	}
}

func newCATemplate(cn string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          newTestSerial(),
		Subject:               pkix.Name{Organization: []string{"Red Hat"}, CommonName: cn},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
}

func newTestKey() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	o.Expect(err).NotTo(o.HaveOccurred())
	return key
}

func newTestSerial() *big.Int {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	o.Expect(err).NotTo(o.HaveOccurred())
	return serial
}

func signTestCert(template, parent *x509.Certificate, key, parentKey *ecdsa.PrivateKey) *x509.Certificate {
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	o.Expect(err).NotTo(o.HaveOccurred())
	cert, err := x509.ParseCertificate(der)
	o.Expect(err).NotTo(o.HaveOccurred())
	return cert
}

func encodeTestPEM(blockType string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}))
}
