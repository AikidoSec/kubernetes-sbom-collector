package service

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"aikidoSec.kubernetes-sbom-collector/internal/clients/agent"
	"aikidoSec.kubernetes-sbom-collector/pkg/models"
)

func TestKeepImageReservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempts := 0
		ctx, stop := keepImageReservation(t.Context(), func(context.Context) error {
			attempts++
			if attempts == 1 {
				return errors.New("temporary network error")
			}
			return nil
		})
		defer stop()
		time.Sleep(16 * time.Minute)
		synctest.Wait()
		if attempts != 4 || ctx.Err() != nil {
			t.Fatalf("expected the scan to keep running after four renewal attempts, got %d (context error: %v)", attempts, ctx.Err())
		}
		stop()
		time.Sleep(reservationRenewInterval)
		if attempts != 4 {
			t.Fatal("heartbeat continued after the scan ended")
		}
	})
}

func TestKeepImageReservationCancelsScan(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		wait time.Duration
	}{
		{"ownership lost", agent.ErrImageReservationLost, reservationRenewInterval},
		{"renewal unavailable", errors.New("agent unavailable"), reservationRenewalLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, stop := keepImageReservation(t.Context(), func(context.Context) error { return tc.err })
				defer stop()
				time.Sleep(tc.wait)
				synctest.Wait()
				if !errors.Is(context.Cause(ctx), agent.ErrImageReservationLost) {
					t.Fatalf("scan was not canceled due to lost reservation: %v", context.Cause(ctx))
				}
			})
		})
	}
}

func TestKeepImageReservationOnOlderAgent(t *testing.T) {
	s := &Service{}
	ctx, stop := s.KeepImageReservation(t.Context(), models.ImageStatus{})
	stop()
	if ctx.Err() != nil {
		t.Fatalf("unexpected scan cancellation: %v", ctx.Err())
	}
}
