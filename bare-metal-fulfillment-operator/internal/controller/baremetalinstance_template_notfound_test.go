/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"errors"

	metal3api "github.com/metal3-io/baremetal-operator/apis/metal3.io/v1alpha1"
	. "github.com/onsi/ginkgo/v2" //nolint:revive,staticcheck
	. "github.com/onsi/gomega"    //nolint:revive,staticcheck
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/osac-project/osac/bare-metal-fulfillment-operator/api/v1alpha1"
	"github.com/osac-project/osac/bare-metal-fulfillment-operator/internal/inventory"
	opv1alpha1 "github.com/osac-project/osac/osac-operator/api/v1alpha1"
	"github.com/osac-project/osac/osac-operator/pkg/provisioning"
)

// OSAC-6942: a template referencing a non-existing AAP playbook must not
// retry forever, and deletion must not wedge behind a missing deprovision
// template.
var _ = Describe("BareMetalInstance missing AAP template", func() {
	const bmiName = "notfound-bmi"
	const bmhName = "notfound-bmh"

	AfterEach(func() {
		cleanupBMI(bmiName)
		cleanupBMH(bmhName)
	})

	BeforeEach(func() {
		ensureTestNamespace(metal3TestNS)
	})

	createInstance := func() *v1alpha1.BareMetalInstance {
		createMetal3BMH(bmhName, map[string]string{
			inventory.Metal3HostTypeLabel: "notfound-node",
		}, metal3api.OperationalStatusOK, metal3api.StateAvailable)

		bmi := &v1alpha1.BareMetalInstance{
			ObjectMeta: metav1.ObjectMeta{Name: bmiName, Namespace: metal3TestNS},
			Spec: v1alpha1.BareMetalInstanceSpec{
				Selector: v1alpha1.HostSelectorSpec{
					HostSelector: map[string]string{"type": "notfound-node"},
				},
				TemplateID: "image_provision",
			},
		}
		Expect(k8sClient.Create(ctx, bmi)).To(Succeed())
		return bmi
	}

	It("stops provisioning with a visible failure instead of retrying forever", func() {
		createInstance()

		reconciler := newMetal3Reconciler()
		reconciler.ProvisioningProvider = &mockProvisioningProvider{
			triggerProvisionFunc: func(_ context.Context, _ client.Object) (*provisioning.ProvisionResult, error) {
				return nil, &provisioning.TemplateNotFoundError{Template: "image_provision"}
			},
		}

		// Allocation, management finalizer, then the first provision attempt
		// observes the missing template.
		reconcileN(reconciler, bmiName, 5)

		bmi := getBMI(bmiName)
		Expect(bmi.Status.Phase).To(Equal(v1alpha1.BareMetalInstancePhaseFailed))
		condition := bmi.GetStatusCondition(v1alpha1.HostConditionProvisionTemplateComplete)
		Expect(condition).NotTo(BeNil())
		Expect(condition.Status).To(Equal(metav1.ConditionFalse))
		Expect(condition.Reason).To(Equal(v1alpha1.HostConditionReasonTemplateNotFound))
		Expect(condition.Message).To(ContainSubstring("image_provision"))
		Expect(condition.Message).To(ContainSubstring("not found"))
		Expect(condition.Message).To(ContainSubstring("immutable"))
		Expect(bmi.Status.ProvisioningJobs).To(BeEmpty())

		// The retry loop is stopped: no requeue and no error on later passes.
		result := reconcileN(reconciler, bmiName, 1)
		Expect(result.IsZero()).To(BeTrue())
		Expect(getBMI(bmiName).Status.Phase).To(Equal(v1alpha1.BareMetalInstancePhaseFailed))
	})

	It("deletes a never-provisioned instance after any deprovision failure", func() {
		createInstance()
		deprovisionCalls := 0

		reconciler := newMetal3Reconciler()
		reconciler.ProvisioningProvider = &mockProvisioningProvider{
			triggerProvisionFunc: func(_ context.Context, _ client.Object) (*provisioning.ProvisionResult, error) {
				return nil, &provisioning.TemplateNotFoundError{Template: "image_provision"}
			},
			triggerDeprovisionFunc: func(_ context.Context, _ client.Object, _ []opv1alpha1.JobStatus) (*provisioning.DeprovisionResult, error) {
				deprovisionCalls++
				return nil, errors.New("AAP unavailable")
			},
		}

		// Provisioning never started: the create template is missing.
		reconcileN(reconciler, bmiName, 5)
		Expect(getBMI(bmiName).Status.ProvisioningJobs).To(BeEmpty())

		// The user deletes the stuck instance. Deprovisioning is attempted but
		// fails; because no lifecycle job was ever recorded, the controller can
		// safely skip the failed cleanup and complete deletion.
		Expect(k8sClient.Delete(ctx, getBMI(bmiName))).To(Succeed())
		reconcileN(reconciler, bmiName, 3)
		Expect(deprovisionCalls).To(Equal(1), "deprovisioning must always be attempted before it is skipped")

		err := k8sClient.Get(ctx, types.NamespacedName{Name: bmiName, Namespace: metal3TestNS}, &v1alpha1.BareMetalInstance{})
		Expect(err).To(HaveOccurred())
		Expect(client.IgnoreNotFound(err)).To(Succeed())

		// The host is released back to the pool.
		Expect(getBMH(bmhName).Spec.ConsumerRef).To(BeNil())
	})

	It("keeps a provisioned instance deleting visibly when the deprovision template is missing", func() {
		createInstance()

		reconciler := newMetal3Reconciler()
		reconciler.ProvisioningProvider = &mockProvisioningProvider{}
		reconcileN(reconciler, bmiName, 10)
		Expect(getBMI(bmiName).Status.Phase).To(Equal(v1alpha1.BareMetalInstancePhaseReady))

		Expect(k8sClient.Delete(ctx, getBMI(bmiName))).To(Succeed())

		// The deprovision template disappears from AAP after provisioning.
		reconciler.ProvisioningProvider = &mockProvisioningProvider{
			triggerDeprovisionFunc: func(_ context.Context, _ client.Object, _ []opv1alpha1.JobStatus) (*provisioning.DeprovisionResult, error) {
				return nil, &provisioning.TemplateNotFoundError{Template: "image_deprovision"}
			},
		}

		// No error and no requeue: the loop stops instead of retrying forever.
		result := reconcileN(reconciler, bmiName, 2)
		Expect(result.IsZero()).To(BeTrue())

		// The instance stays deleting with the finalizer held and a visible
		// reason instead of a generic error loop.
		bmi := getBMI(bmiName)
		Expect(bmi.GetFinalizers()).To(ContainElement(BareMetalInstanceManagementFinalizer))
		condition := bmi.GetStatusCondition(v1alpha1.HostConditionDeprovisionTemplateComplete)
		Expect(condition).NotTo(BeNil())
		Expect(condition.Status).To(Equal(metav1.ConditionFalse))
		Expect(condition.Reason).To(Equal(v1alpha1.HostConditionReasonTemplateNotFound))
		Expect(condition.Message).To(ContainSubstring("image_deprovision"))
		Expect(condition.Message).To(ContainSubstring("not found"))
		Expect(condition.Message).To(ContainSubstring("will not be retried"))

		// The provisioned host is not silently released back to the pool.
		Expect(getBMH(bmhName).Spec.ConsumerRef).NotTo(BeNil())
	})

	Describe("deprovision failure policy", func() {
		newBMI := func(reason string, jobs []opv1alpha1.JobStatus) *v1alpha1.BareMetalInstance {
			bmi := &v1alpha1.BareMetalInstance{
				Status: v1alpha1.BareMetalInstanceStatus{ProvisioningJobs: jobs},
			}
			if reason != "" {
				bmi.SetStatusCondition(
					v1alpha1.HostConditionProvisionTemplateComplete,
					metav1.ConditionFalse,
					reason,
					"provisioning failed",
				)
			}
			return bmi
		}

		It("allows skipping only after a missing provision template with no recorded jobs", func() {
			Expect(canSkipDeprovisioning(newBMI(v1alpha1.HostConditionReasonTemplateNotFound, nil))).To(BeTrue())
			Expect(canSkipDeprovisioning(newBMI(v1alpha1.HostConditionReasonTemplateFailed, nil))).To(BeFalse())
			Expect(canSkipDeprovisioning(newBMI("", nil))).To(BeFalse())
			Expect(canSkipDeprovisioning(newBMI(v1alpha1.HostConditionReasonTemplateNotFound, []opv1alpha1.JobStatus{{
				JobID: "some-lifecycle-job", Type: opv1alpha1.JobTypeDeprovision,
			}}))).To(BeFalse())
		})

		It("requeues failures by default except for a missing deprovision template", func() {
			Expect(shouldRequeueDeprovisioning(errors.New("AAP unavailable"))).To(BeTrue())
			Expect(shouldRequeueDeprovisioning(
				&provisioning.TemplateNotFoundError{Template: "image_deprovision"},
			)).To(BeFalse())
		})

		It("stops the deprovision lifecycle after a terminal missing-template failure", func() {
			bmi := newBMI("", []opv1alpha1.JobStatus{{
				JobID:                  "deprovision-job",
				Type:                   opv1alpha1.JobTypeDeprovision,
				State:                  opv1alpha1.JobStateFailed,
				BlockDeletionOnFailure: true,
			}})
			bmi.SetStatusCondition(
				v1alpha1.HostConditionDeprovisionTemplateComplete,
				metav1.ConditionFalse,
				v1alpha1.HostConditionReasonTemplateNotFound,
				"deprovision template is missing",
			)

			Expect(hasTerminalDeprovisioningFailure(bmi)).To(BeTrue())
		})

		It("keeps the history limit positive so trimming cannot erase launched jobs", func() {
			// canSkipDeprovisioning treats an empty history as proof that
			// nothing was ever provisioned. AppendJob trims after appending,
			// so a zero limit would erase the job it just recorded and break
			// that proof for an actually-provisioned host.
			Expect(maxJobHistory).To(BeNumerically(">=", 1))
		})
	})
})
